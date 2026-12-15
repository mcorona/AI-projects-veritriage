"""The OpenAI-compatible adapter: the request, the reply, and what it never leaks."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from veritriage.llm.client import Message, ModelError, ToolCall, ToolSpec
from veritriage.llm.openai_compat import OpenAICompatClient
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
    """Keep the test output clean: the handlers below do not log each request."""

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

    result = client.complete(QUESTION, [READ_FILE])

    assert transport.request is not None
    url, headers, body, timeout_s = transport.request
    assert url == "http://gateway.test/v1/chat/completions"
    assert headers["Authorization"] == f"Bearer {KEY}"
    assert timeout_s == 300
    sent = json.loads(body)
    assert sent["model"] == "test-model"
    assert sent["tools"][0]["function"]["name"] == "read_file"
    expected = ToolCall(id="call_1", name="read_file", arguments='{"path": "a.py"}')
    assert result.tool_calls == (expected,)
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


def test_error_messages_never_contain_the_key_or_the_reply_body():
    failing = FakeTransport(500, f'{{"error": "bad key {KEY}"}}'.encode())
    client = OpenAICompatClient(misaipower("http://gateway.test/v1"), transport=failing)

    with pytest.raises(ModelError) as http_error:
        client.complete(QUESTION, [READ_FILE])
    assert KEY not in str(http_error.value)
    assert "bad key" not in str(http_error.value)

    offline = OpenAICompatClient(misaipower("http://gateway.test/v1"), transport=unreachable)
    with pytest.raises(ModelError) as network_error:
        offline.complete(QUESTION, [READ_FILE])
    assert KEY not in str(network_error.value)
