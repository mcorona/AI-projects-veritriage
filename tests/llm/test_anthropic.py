"""The Anthropic Messages adapter: request shape, reply shape, limits, and key handling."""

from __future__ import annotations

import dataclasses
import http.server
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from veritriage.llm.anthropic import API_VERSION, AnthropicClient
from veritriage.llm.client import (
    Message,
    ModelError,
    Reply,
    ToolCall,
    ToolSpec,
    UnfinishedReply,
    Usage,
)
from veritriage.llm.profiles import ResolvedProfile, load_profiles, resolve
from veritriage.llm.transport import MAX_RESPONSE_BYTES, default_transport

KEY = "sk-ant-test-KEY-123"
READ_FILE = ToolSpec(
    name="read_file",
    description="Read one file.",
    parameters={
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
        "additionalProperties": False,
    },
)
QUESTION = [Message(role="user", content="Review this repository.")]


def anthropic_profile() -> ResolvedProfile:
    env = {"VERITRIAGE_ANTHROPIC_API_KEY": KEY}
    return resolve(load_profiles()["anthropic"], env=env, synthetic_target=True)


def anthropic_without_key() -> ResolvedProfile:
    return dataclasses.replace(anthropic_profile(), api_key=None)


def reply_body(**changes: Any) -> bytes:
    """A complete reply in the documented shape; `changes` replaces top-level fields."""
    body: dict[str, Any] = {
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 3, "output_tokens": 2},
    }
    return json.dumps({**body, **changes}).encode("utf-8")


def client_for(body: bytes) -> AnthropicClient:
    return AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=FakeTransport(200, body)
    )


class FakeTransport:
    def __init__(self, status: int = 200, body: bytes = b"") -> None:
        self.status = status
        self.body = body
        self.request: tuple[str, dict[str, str], bytes, float] | None = None

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        self.request = (url, headers, body, timeout_s)
        return self.status, self.body


def unreachable(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
    raise OSError(f"connection refused: {url}")


@contextmanager
def local_server(handler: type[http.server.BaseHTTPRequestHandler]) -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def silent(handler: type[http.server.BaseHTTPRequestHandler]) -> type:
    class Quiet(handler):  # type: ignore[valid-type,misc]
        def log_message(self, format: str, *args: Any) -> None:
            return

    return Quiet


def client_over_http(server_url: str) -> AnthropicClient:
    """The adapter over the real transport, with its https host swapped for a local server."""

    def transport(url: str, headers: dict[str, str], body: bytes, timeout_s: float):
        local = url.replace("https://gateway.test", server_url)
        return default_transport(local, headers, body, timeout_s)

    return AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=transport
    )


def test_builds_the_request_and_maps_text_tool_use_and_usage():
    reply = {
        "content": [
            {"type": "text", "text": "Let me inspect that file."},
            {
                "type": "tool_use",
                "id": "toolu_1",
                "name": "read_file",
                "input": {"path": "a.py", "line": 3},
            },
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 30, "output_tokens": 12},
    }
    transport = FakeTransport(200, json.dumps(reply).encode())
    client = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=transport
    )
    conversation = [
        Message(role="system", content="You review code."),
        Message(role="user", content="Review this repository."),
        Message(
            role="assistant",
            content="I will inspect it.",
            tool_calls=(ToolCall(id="call_0", name="read_file", arguments='{"path": "a.py"}'),),
        ),
        Message(role="tool", content="print('hi')", tool_call_id="call_0"),
    ]

    result = client.complete(conversation, [READ_FILE])

    assert transport.request is not None
    url, headers, body, timeout_s = transport.request
    assert url == "https://gateway.test/v1/messages"
    assert headers["x-api-key"] == KEY
    assert headers["anthropic-version"] == API_VERSION
    assert headers["Content-Type"] == "application/json"
    assert timeout_s == 120
    sent = json.loads(body)
    assert sent["model"] == "claude-sonnet-5-6"
    assert sent["max_tokens"] == 4096
    assert not {"temperature", "top_p", "top_k"} & set(sent)  # this API version answers 400
    assert "output_config" not in sent
    assert sent["system"] == "You review code."
    assert sent["tools"] == [
        {
            "name": "read_file",
            "description": "Read one file.",
            "input_schema": READ_FILE.parameters,
        }
    ]
    assert sent["tool_choice"] == {"type": "auto"}
    assert sent["messages"][0] == {"role": "user", "content": "Review this repository."}
    assert sent["messages"][1] == {
        "role": "assistant",
        "content": [
            {"type": "text", "text": "I will inspect it."},
            {"type": "tool_use", "id": "call_0", "name": "read_file", "input": {"path": "a.py"}},
        ],
    }
    assert sent["messages"][2] == {
        "role": "user",
        "content": [{"type": "tool_result", "tool_use_id": "call_0", "content": "print('hi')"}],
    }
    assert result == Reply(
        text="Let me inspect that file.",
        tool_calls=(
            ToolCall(id="toolu_1", name="read_file", arguments='{"line":3,"path":"a.py"}'),
        ),
        total_tokens=42,
        usage=Usage(input_tokens=30, output_tokens=12),
    )


def test_uses_the_official_endpoint_and_omits_tools_when_none_are_offered():
    transport = FakeTransport(200, reply_body())
    client = AnthropicClient(anthropic_profile(), transport=transport)

    client.complete([Message(role="system", content="a"), Message(role="system", content="b")], [])

    assert transport.request is not None
    url, _, body, _ = transport.request
    assert url == "https://api.anthropic.com/v1/messages"
    sent = json.loads(body)
    assert sent["system"] == "a\n\nb"
    assert sent["messages"] == []
    assert "tools" not in sent
    assert "tool_choice" not in sent


def test_groups_consecutive_tool_results_in_one_user_message():
    transport = FakeTransport(200, reply_body())
    client = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=transport
    )
    conversation = [
        Message(role="user", content="Scan."),
        Message(
            role="assistant",
            content="",
            tool_calls=(
                ToolCall(id="call_1", name="read_file", arguments='{"path": "a.py"}'),
                ToolCall(id="call_2", name="read_file", arguments='{"path": "b.py"}'),
            ),
        ),
        Message(role="tool", content="a", tool_call_id="call_1"),
        Message(role="tool", content="b", tool_call_id="call_2"),
    ]

    client.complete(conversation, [])

    assert transport.request is not None
    sent = json.loads(transport.request[2])
    assert sent["messages"][1] == {
        "role": "assistant",
        "content": [
            {"type": "tool_use", "id": "call_1", "name": "read_file", "input": {"path": "a.py"}},
            {"type": "tool_use", "id": "call_2", "name": "read_file", "input": {"path": "b.py"}},
        ],
    }
    assert sent["messages"][2] == {
        "role": "user",
        "content": [
            {"type": "tool_result", "tool_use_id": "call_1", "content": "a"},
            {"type": "tool_result", "tool_use_id": "call_2", "content": "b"},
        ],
    }


def test_refuses_a_profile_without_an_api_key():
    with pytest.raises(ModelError, match="needs an API key"):
        AnthropicClient(anthropic_without_key())


def test_refuses_base_urls_that_are_not_http_or_https():
    for bad in ["file:///etc/passwd", "ftp://gateway.test"]:
        with pytest.raises(ModelError, match="base URL"):
            AnthropicClient(anthropic_profile(), base_url=bad)


def test_refuses_a_non_positive_max_tokens():
    for bad in (0, -1):
        with pytest.raises(ValueError, match="max_tokens"):
            AnthropicClient(anthropic_profile(), max_tokens=bad)


def test_refuses_to_send_the_key_in_clear_text():
    for bad in ["http://gateway.test", "http://localhost:8080"]:  # a proxy can see localhost too
        with pytest.raises(ModelError, match="must use https"):
            AnthropicClient(anthropic_profile(), base_url=bad)


@pytest.mark.parametrize("bad", ["sk-ant\nKEY-123", "sk-ant\u00e9KEY-123"])
def test_refuses_a_malformed_key_without_showing_it(bad):
    resolved = dataclasses.replace(anthropic_profile(), api_key=bad)

    with pytest.raises(ModelError, match="not valid") as error:
        AnthropicClient(resolved)

    assert "KEY-123" not in str(error.value)


@pytest.mark.parametrize("field", ["cache_creation_input_tokens", "cache_read_input_tokens"])
def test_refuses_cached_tokens_because_they_have_another_price(field):
    counts = {"input_tokens": 3, "output_tokens": 2}

    with pytest.raises(ModelError, match="cached tokens"):
        client_for(reply_body(usage={**counts, field: 1})).complete(QUESTION, [])
    for unused in (0, None):
        assert client_for(reply_body(usage={**counts, field: unused})).complete(QUESTION, [])


def test_sends_the_chosen_effort_and_output_limit():
    transport = FakeTransport(200, reply_body())
    client = AnthropicClient(
        anthropic_profile(),
        base_url="https://gateway.test",
        transport=transport,
        max_tokens=1,
        effort="low",
    )

    client.complete(QUESTION, [])

    assert transport.request is not None
    sent = json.loads(transport.request[2])
    assert sent["max_tokens"] == 1
    assert sent["output_config"] == {"effort": "low"}


def test_empty_assistant_content_is_sent_as_an_empty_string():
    transport = FakeTransport(200, reply_body())
    client = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=transport
    )

    client.complete([Message(role="assistant", content="")], [])

    assert transport.request is not None
    assert json.loads(transport.request[2])["messages"] == [{"role": "assistant", "content": ""}]


def test_does_not_follow_redirects_so_the_key_stays_with_the_host():
    target_hits: list[str | None] = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            target_hits.append(self.headers.get("x-api-key"))
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    class Redirector(http.server.BaseHTTPRequestHandler):
        location = ""

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(302)
            self.send_header("Location", self.location)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with local_server(silent(Target)) as target_url:
        redirect_class = type("Redirect", (silent(Redirector),), {"location": target_url})
        with local_server(redirect_class) as redirector_url:
            with pytest.raises(ModelError, match="HTTP 302"):
                client_over_http(redirector_url).complete(QUESTION, [])

    assert target_hits == []


def test_the_real_http_path_refuses_replies_over_the_size_limit():
    class Oversized(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = b" " * (MAX_RESPONSE_BYTES + 1)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with local_server(silent(Oversized)) as url:
        with pytest.raises(ModelError, match="size limit"):
            client_over_http(url).complete(QUESTION, [])


def test_accepts_a_reply_of_exactly_the_size_limit():
    body = reply_body()
    padded = body + b" " * (MAX_RESPONSE_BYTES - len(body))
    client = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=FakeTransport(200, padded)
    )

    assert client.complete(QUESTION, []).text == "ok"


def test_refuses_every_status_outside_the_2xx_range():
    for status in (199, 300, 404):
        client = AnthropicClient(
            anthropic_profile(),
            base_url="https://gateway.test",
            transport=FakeTransport(status, reply_body()),
        )
        with pytest.raises(ModelError, match=f"HTTP {status}"):
            client.complete(QUESTION, [])


@pytest.mark.parametrize(
    "usage",
    [
        None,
        {},
        {"input_tokens": 3},
        {"output_tokens": 2},
        {"input_tokens": -1, "output_tokens": 2},
        {"input_tokens": 3, "output_tokens": -1},
        {"input_tokens": "3", "output_tokens": 2},
        {"input_tokens": True, "output_tokens": 2},
        {"input_tokens": 3, "output_tokens": 2.5},
    ],
)
def test_a_reply_without_exact_usage_is_refused_because_its_cost_is_unknown(usage):
    with pytest.raises(ModelError, match="expected shape"):
        client_for(reply_body(usage=usage)).complete(QUESTION, [])


def test_accepts_zero_token_counts():
    reply = client_for(reply_body(usage={"input_tokens": 0, "output_tokens": 0}))

    assert reply.complete(QUESTION, []).usage == Usage(input_tokens=0, output_tokens=0)


@pytest.mark.parametrize("stop_reason", ["end_turn", "stop_sequence"])
def test_accepts_replies_that_finished(stop_reason):
    assert client_for(reply_body(stop_reason=stop_reason)).complete(QUESTION, []).text == "ok"


@pytest.mark.parametrize(
    "stop_reason",
    [
        "max_tokens",
        "model_context_window_exceeded",
        "refusal",
        "pause_turn",
        "schema_enforcement_failed",
        "a_future_reason",
        None,
        42,
        ["end_turn"],
    ],
)
def test_refuses_replies_that_did_not_finish(stop_reason):
    with pytest.raises(ModelError, match="did not finish"):
        client_for(reply_body(stop_reason=stop_reason)).complete(QUESTION, [])


def test_a_reply_cut_by_the_model_says_what_it_cost():
    body = reply_body(
        stop_reason="max_tokens", model="claude-x", usage={"input_tokens": 7, "output_tokens": 9}
    )

    with pytest.raises(UnfinishedReply) as cut:
        client_for(body).complete(QUESTION, [])
    assert (cut.value.usage, cut.value.model) == (Usage(7, 9), "claude-x")


def test_an_unknown_reason_is_not_blamed_on_the_model():
    with pytest.raises(ModelError) as failure:
        client_for(reply_body(stop_reason="a_future_reason")).complete(QUESTION, [])
    assert not isinstance(failure.value, UnfinishedReply)


def test_skips_thinking_blocks_and_keeps_them_out_of_the_text():
    content = [
        {"type": "thinking", "thinking": "private reasoning", "signature": "abc"},
        {"type": "redacted_thinking", "data": "xyz"},
        {"type": "text", "text": "[2]"},
    ]

    assert client_for(reply_body(content=content)).complete(QUESTION, []).text == "[2]"


def test_sends_thinking_back_exactly_as_it_came_after_a_tool_call():
    content = [
        {"type": "thinking", "thinking": "", "signature": "abc"},
        {"type": "text", "text": "Reading."},
        {"type": "redacted_thinking", "data": "xyz"},
        {"type": "tool_use", "id": "toolu_1", "name": "read_file", "input": {"z": 1, "a": "é"}},
    ]
    transport = FakeTransport(200, reply_body(content=content, stop_reason="tool_use"))
    client = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=transport
    )

    reply = client.complete(QUESTION, [READ_FILE])
    assert reply.text == "Reading."
    turn = Message(
        role="assistant",
        content=reply.text,
        tool_calls=reply.tool_calls,
        reasoning=reply.reasoning,
    )
    result = Message(role="tool", content="x", tool_call_id="toolu_1")
    client.complete([*QUESTION, turn, result], [READ_FILE])

    assert transport.request is not None
    sent = json.loads(transport.request[2])["messages"]
    assert sent[1] == {"role": "assistant", "content": content}
    assert list(sent[1]["content"][3]["input"]) == ["z", "a"]  # not even the keys move
    assert sent[2]["content"][0]["tool_use_id"] == "toolu_1"


def test_a_reply_without_thinking_has_no_reasoning_to_send_back():
    assert client_for(reply_body()).complete(QUESTION, []).reasoning is None


@pytest.mark.parametrize("reasoning", ["not json", "{}", '"text"'])
def test_refuses_reasoning_that_did_not_come_from_this_api(reasoning):
    turn = Message(role="assistant", content="x", reasoning=reasoning)

    with pytest.raises(ModelError, match="expected shape"):
        client_for(reply_body()).complete([turn], [])


def test_reports_the_model_that_answered():
    assert client_for(reply_body(model="claude-x")).complete(QUESTION, []).model == "claude-x"
    for unnamed in (None, 42):
        assert client_for(reply_body(model=unnamed)).complete(QUESTION, []).model is None


def test_error_messages_never_contain_the_key_or_the_reply_body():
    failing = FakeTransport(500, f'{{"error": "bad key {KEY}"}}'.encode())
    client = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=failing
    )
    with pytest.raises(ModelError) as http_error:
        client.complete(QUESTION, [])
    assert KEY not in str(http_error.value)
    assert "bad key" not in str(http_error.value)

    malformed = FakeTransport(200, f"not json, key {KEY}".encode())
    shape = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=malformed
    )
    with pytest.raises(ModelError) as shape_error:
        shape.complete(QUESTION, [])
    assert KEY not in str(shape_error.value)

    offline = AnthropicClient(
        anthropic_profile(), base_url="https://gateway.test", transport=unreachable
    )
    with pytest.raises(ModelError) as network_error:
        offline.complete(QUESTION, [])
    assert KEY not in str(network_error.value)


@pytest.mark.parametrize(
    "content",
    [
        "not a list",
        [42],
        [{"type": "text", "text": 42}],
        [{"type": "unknown", "text": "x"}],
        [{"type": "tool_use", "id": "toolu_1", "name": "read_file", "input": "not an object"}],
        [{"type": "tool_use", "id": 42, "name": "read_file", "input": {}}],
        [{"type": "tool_use", "id": "toolu_1", "name": 42, "input": {}}],
        [{"type": "tool_use", "id": "toolu_1", "input": {}}],
    ],
)
def test_malformed_content_blocks_are_refused(content):
    with pytest.raises(ModelError, match="expected shape"):
        client_for(reply_body(content=content)).complete(QUESTION, [])


def test_a_reply_that_is_not_an_object_is_refused():
    with pytest.raises(ModelError, match="expected shape"):
        client_for(b"[]").complete(QUESTION, [])


@pytest.mark.parametrize(
    "arguments",
    ["not json", '{"path": "a.py"', "[]", "null", '"text"'],
)
def test_assistant_tool_arguments_must_be_a_json_object(arguments):
    conversation = [
        Message(
            role="assistant",
            content="",
            tool_calls=(ToolCall(id="call_0", name="read_file", arguments=arguments),),
        )
    ]
    client = AnthropicClient(
        anthropic_profile(),
        base_url="https://gateway.test",
        transport=FakeTransport(200, reply_body()),
    )

    with pytest.raises(ModelError, match="tool call arguments"):
        client.complete(conversation, [])


def test_a_tool_result_needs_a_tool_call_id():
    client = AnthropicClient(
        anthropic_profile(),
        base_url="https://gateway.test",
        transport=FakeTransport(200, reply_body()),
    )

    with pytest.raises(ModelError, match="tool_call_id"):
        client.complete([Message(role="tool", content="result", tool_call_id=None)], [])
