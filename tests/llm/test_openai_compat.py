"""The OpenAI-compatible adapter: the request, the reply, the limits, and what it never leaks."""

from __future__ import annotations

import dataclasses
import http.server
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from veritriage.llm.client import (
    Message,
    ModelError,
    Reply,
    ToolCall,
    ToolSpec,
    UnfinishedReply,
    Usage,
)
from veritriage.llm.openai_compat import MAX_RESPONSE_BYTES, OpenAICompatClient
from veritriage.llm.profiles import ResolvedProfile, load_profiles, resolve

KEY = "sk-test-KEY-123"
READ_FILE = ToolSpec(
    name="read_file",
    description="Read one file.",
    parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
)
QUESTION = [Message(role="user", content="Review this repository.")]


def misaipower(base_url: str) -> ResolvedProfile:
    env = {
        "OMNIROUTE_BASE_URL": base_url,
        "OMNIROUTE_API_KEY": KEY,
        "MISAIPOWER_MODEL": "test-model",
    }
    return resolve(load_profiles()["misaipower"], env=env, synthetic_target=True)


def misaipower_without_key(base_url: str) -> ResolvedProfile:
    """misAIPower's own profile with no key, to exercise the branch that sends no header."""
    return dataclasses.replace(misaipower(base_url), api_key=None)


def reply_body(content: str = "ok", usage: int | None = None) -> bytes:
    body: dict[str, Any] = {"choices": [{"message": {"role": "assistant", "content": content}}]}
    if usage is not None:
        body["usage"] = {"total_tokens": usage}
    return json.dumps(body).encode("utf-8")


class FakeTransport:
    """Stands in for the network: records the request and returns a fixed status and body."""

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
    """Keep test output clean: the handlers below do not log each request."""

    class Quiet(handler):  # type: ignore[valid-type,misc]
        def log_message(self, format: str, *args: Any) -> None:
            return

    return Quiet


def test_builds_the_request_and_maps_tool_calls_and_tokens():
    reply = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "read_file", "arguments": '{"path": "a.py"}'},
                        }
                    ],
                }
            }
        ],
        "usage": {"total_tokens": 42},
    }
    transport = FakeTransport(200, json.dumps(reply).encode())
    client = OpenAICompatClient(misaipower("http://gateway.test/v1"), transport=transport)
    conversation = [
        Message(role="system", content="You review code."),
        Message(role="user", content="Review this repository."),
        Message(
            role="assistant",
            content="",
            tool_calls=(ToolCall(id="call_0", name="read_file", arguments='{"path": "a.py"}'),),
        ),
        Message(role="tool", content="print('hi')", tool_call_id="call_0"),
    ]

    result = client.complete(conversation, [READ_FILE])

    assert transport.request is not None
    url, headers, body, timeout_s = transport.request
    assert url == "http://gateway.test/v1/chat/completions"
    assert headers["Authorization"] == f"Bearer {KEY}"
    assert timeout_s == 300
    sent = json.loads(body)
    assert sent["model"] == "test-model"
    assert sent["tools"][0]["function"]["name"] == "read_file"
    assert sent["messages"][2]["tool_calls"][0]["id"] == "call_0"
    assert sent["messages"][2]["tool_calls"][0]["function"]["arguments"] == '{"path": "a.py"}'
    assert sent["messages"][3] == {
        "role": "tool",
        "tool_call_id": "call_0",
        "content": "print('hi')",
    }
    expected = ToolCall(id="call_1", name="read_file", arguments='{"path": "a.py"}')
    assert result.tool_calls == (expected,)
    assert result.text == ""  # a null content field becomes empty text
    assert result.total_tokens == 42


def test_refuses_base_urls_that_are_not_http_or_https():
    for bad in ["file:///etc/passwd", "ftp://gateway.test/v1"]:
        with pytest.raises(ModelError):
            OpenAICompatClient(misaipower(bad), transport=FakeTransport())


def test_does_not_follow_redirects_so_the_key_stays_with_the_host():
    target_hits: list[str | None] = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            target_hits.append(self.headers.get("Authorization"))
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
        redirect_class = type("Redirect", (silent(Redirector),), {"location": target_url + "/v1"})
        with local_server(redirect_class) as redirector_url:
            client = OpenAICompatClient(misaipower(redirector_url + "/v1"))
            with pytest.raises(ModelError):
                client.complete(QUESTION, [READ_FILE])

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
        client = OpenAICompatClient(misaipower(url + "/v1"))
        with pytest.raises(ModelError, match="size limit"):
            client.complete(QUESTION, [READ_FILE])


def test_accepts_a_reply_of_exactly_the_size_limit():
    body = reply_body("ok")
    padded = body + b" " * (MAX_RESPONSE_BYTES - len(body))  # trailing spaces are valid JSON
    client = OpenAICompatClient(
        misaipower("http://gateway.test/v1"), transport=FakeTransport(200, padded)
    )

    assert client.complete(QUESTION, [READ_FILE]).text == "ok"


def test_refuses_every_status_outside_the_2xx_range():
    for status in (199, 300, 404):
        client = OpenAICompatClient(
            misaipower("http://gateway.test/v1"),
            transport=FakeTransport(status, reply_body()),
        )
        with pytest.raises(ModelError, match=f"HTTP {status}"):
            client.complete(QUESTION, [READ_FILE])


def test_a_profile_without_a_key_sends_no_authorization_header():
    transport = FakeTransport(200, reply_body("ok"))
    client = OpenAICompatClient(
        misaipower_without_key("http://gateway.test/v1"), transport=transport
    )

    client.complete(QUESTION, [READ_FILE])

    assert transport.request is not None
    _, headers, _, _ = transport.request
    assert "Authorization" not in headers


def test_a_reply_without_usage_counts_zero_tokens():
    client = OpenAICompatClient(
        misaipower("http://gateway.test/v1"), transport=FakeTransport(200, reply_body("done"))
    )

    result = client.complete(QUESTION, [READ_FILE])

    assert (result.text, result.total_tokens) == ("done", 0)


def test_error_messages_never_contain_the_key_or_the_reply_body():
    failing = FakeTransport(500, f'{{"error": "bad key {KEY}"}}'.encode())
    client = OpenAICompatClient(misaipower("http://gateway.test/v1"), transport=failing)

    with pytest.raises(ModelError) as http_error:
        client.complete(QUESTION, [READ_FILE])
    assert KEY not in str(http_error.value)
    assert "bad key" not in str(http_error.value)

    malformed = FakeTransport(200, f"not json, key {KEY}".encode())
    shape = OpenAICompatClient(misaipower("http://gateway.test/v1"), transport=malformed)
    with pytest.raises(ModelError) as shape_error:
        shape.complete(QUESTION, [READ_FILE])
    assert KEY not in str(shape_error.value)

    offline = OpenAICompatClient(misaipower("http://gateway.test/v1"), transport=unreachable)
    with pytest.raises(ModelError) as network_error:
        offline.complete(QUESTION, [READ_FILE])
    assert KEY not in str(network_error.value)


def answered(**changes: Any) -> OpenAICompatClient:
    """A client whose endpoint gives one complete reply; `changes` replaces top-level fields."""
    choice = {"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}
    body = {"choices": [choice], "usage": {"total_tokens": 5}, **changes}
    return OpenAICompatClient(
        misaipower("http://gateway.test/v1"),
        transport=FakeTransport(200, json.dumps(body).encode()),
    )


@pytest.mark.parametrize(("sent", "received"), [(3, 2), (3, 0)])
def test_separates_input_from_output_tokens(sent, received):
    usage = {"prompt_tokens": sent, "completion_tokens": received, "total_tokens": sent + received}

    assert answered(usage=usage).complete(QUESTION, []).usage == Usage(sent, received)


@pytest.mark.parametrize(
    "usage",
    [
        None,
        {"total_tokens": 5},
        {"prompt_tokens": 3},
        {"prompt_tokens": 3, "completion_tokens": -2},
        {"prompt_tokens": "3", "completion_tokens": 2},
        {"prompt_tokens": True, "completion_tokens": 2},
    ],
)
def test_usage_that_cannot_be_split_is_unknown_and_not_zero(usage):
    assert answered(usage=usage).complete(QUESTION, []).usage is None


@pytest.mark.parametrize(
    "reason", ["length", "content_filter", "insufficient_system_resource", "aborted"]
)
def test_refuses_a_reply_that_did_not_finish(reason):
    choice = {"message": {"role": "assistant", "content": "partial"}, "finish_reason": reason}

    with pytest.raises(ModelError, match=f"did not finish: {reason}"):
        answered(choices=[choice]).complete(QUESTION, [])


@pytest.mark.parametrize(
    ("reason", "is_the_model"),
    [
        ("length", True),
        ("content_filter", True),
        ("insufficient_system_resource", False),
        ("aborted", False),
    ],
)
def test_only_the_model_is_blamed_for_what_the_model_did(reason, is_the_model):
    choice = {"message": {"role": "assistant", "content": "partial"}, "finish_reason": reason}
    usage = {"prompt_tokens": 7, "completion_tokens": 9}

    with pytest.raises(ModelError) as failure:
        answered(choices=[choice], usage=usage, model="m-1").complete(QUESTION, [])
    assert isinstance(failure.value, UnfinishedReply) == is_the_model
    if is_the_model:
        assert (failure.value.usage, failure.value.model) == (Usage(7, 9), "m-1")


def test_sends_reasoning_back_and_keeps_it_out_of_the_answer():
    message = {"role": "assistant", "content": "ok", "reasoning_content": "private"}
    reply = answered(choices=[{"message": message}]).complete(QUESTION, [])
    assert (reply.text, reply.reasoning) == ("ok", "private")

    transport = FakeTransport(200, reply_body())
    client = OpenAICompatClient(misaipower("http://gateway.test/v1"), transport=transport)
    turns = [
        Message(role="assistant", content="ok", reasoning=reply.reasoning),
        Message(role="assistant", content="none"),
    ]
    client.complete(turns, [])

    assert transport.request is not None
    sent = json.loads(transport.request[2])
    assert sent["messages"][0]["reasoning_content"] == "private"
    assert "reasoning_content" not in sent["messages"][1]
    assert not {"tools", "tool_choice", "max_tokens", "reasoning_effort"} & set(sent)


def test_empty_reasoning_is_kept_because_the_api_asks_for_the_field_back():
    message = {"role": "assistant", "content": "ok", "reasoning_content": ""}

    assert answered(choices=[{"message": message}]).complete(QUESTION, []).reasoning == ""


def test_reasoning_stays_out_of_repr():
    reply = Reply(text="ok", tool_calls=(), total_tokens=1, reasoning="private")
    turn = Message(role="assistant", content="ok", reasoning="private")

    assert "private" not in repr(reply) + repr(turn)


@pytest.mark.parametrize("bad", ["sk-one\nsk-two", "sk-clavé", "sk-ключ"])
def test_refuses_a_malformed_key_without_showing_it(bad):
    resolved = dataclasses.replace(misaipower("http://127.0.0.1:9/v1"), api_key=bad)

    with pytest.raises(ModelError, match="header is not valid") as error:
        OpenAICompatClient(resolved).complete(QUESTION, [])
    assert bad not in str(error.value)


def test_a_paid_profile_cannot_be_used_without_the_spending_guard():
    resolved = misaipower("https://api.test")
    paid = dataclasses.replace(resolved.profile, paid=True)

    with pytest.raises(ModelError, match="open_paid_client"):
        OpenAICompatClient(dataclasses.replace(resolved, profile=paid))


@pytest.mark.parametrize("reasoning", [None, 42])
def test_absent_or_malformed_reasoning_is_ignored(reasoning):
    message = {"role": "assistant", "content": "ok", "reasoning_content": reasoning}

    assert answered(choices=[{"message": message}]).complete(QUESTION, []).reasoning is None


def test_sends_the_output_limit_and_effort_and_reports_the_model_that_answered():
    transport = FakeTransport(
        200, json.dumps({**json.loads(reply_body()), "model": "m-1"}).encode()
    )
    client = OpenAICompatClient(
        misaipower("http://gateway.test/v1"), transport=transport, max_tokens=1, effort="low"
    )

    assert client.complete(QUESTION, []).model == "m-1"
    assert transport.request is not None
    sent = json.loads(transport.request[2])
    assert (sent["max_tokens"], sent["reasoning_effort"]) == (1, "low")
    with pytest.raises(ValueError, match="max_tokens"):
        OpenAICompatClient(misaipower("http://gateway.test/v1"), max_tokens=0)


@pytest.mark.parametrize(
    "tool_call",
    [
        {"id": "call_1", "type": "function", "function": {"name": 42, "arguments": "{}"}},
        {
            "id": "call_1",
            "type": "function",
            "function": {"name": "read_file", "arguments": {"path": "a.py"}},
        },
        {"id": 42, "type": "function", "function": {"name": "read_file", "arguments": "{}"}},
        {"id": "call_1", "type": "function"},
        "not an object",
    ],
)
def test_a_tool_call_whose_fields_are_not_strings_is_refused(tool_call):
    message = {
        "choices": [
            {"message": {"role": "assistant", "content": None, "tool_calls": [tool_call]}},
        ],
        "usage": {"total_tokens": 1},
    }
    client = OpenAICompatClient(
        misaipower("http://gateway.test/v1"),
        transport=FakeTransport(200, json.dumps(message).encode()),
    )

    with pytest.raises(ModelError, match="expected shape"):
        client.complete(QUESTION, [READ_FILE])
