"""Adapter for OpenAI-compatible chat endpoints: misAIPower (OmniRoute) and LM Studio.

Standard library only, so the adapter adds no dependency. Redirects are not followed, so the API
key is never sent to a host the profile did not name. Replies are size-limited and parsed strictly.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

from veritriage.llm.client import Message, ModelError, Reply, ToolCall, ToolSpec
from veritriage.llm.profiles import ResolvedProfile

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
ALLOWED_SCHEMES = ("http", "https")

# (url, headers, body, timeout in seconds) -> (HTTP status, raw reply bytes)
Transport = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect. A 3xx comes back as an error, and the key is not resent elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirects)


def _default_transport(
    url: str, headers: dict[str, str], body: bytes, timeout_s: float
) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with _OPENER.open(request, timeout=timeout_s) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        return error.code, b""  # the body of an error reply is never used, so it is not read


class OpenAICompatClient:
    """Calls `<base_url>/chat/completions` for one resolved profile."""

    def __init__(self, resolved: ResolvedProfile, *, transport: Transport = _default_transport):
        if urlsplit(resolved.base_url or "").scheme not in ALLOWED_SCHEMES:
            raise ModelError("the base URL must use http or https")
        self._resolved = resolved
        self._base_url = (resolved.base_url or "").rstrip("/")
        self._transport = transport

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        payload = {
            "model": self._resolved.model,
            "messages": [_wire_message(message) for message in messages],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters,
                    },
                }
                for tool in tools
            ],
            "tool_choice": "auto",
        }
        headers = {"Content-Type": "application/json"}
        if self._resolved.api_key:
            headers["Authorization"] = f"Bearer {self._resolved.api_key}"
        try:
            status, raw = self._transport(
                f"{self._base_url}/chat/completions",
                headers,
                json.dumps(payload).encode("utf-8"),
                float(self._resolved.profile.timeout_s),
            )
        except OSError:
            raise ModelError("the model endpoint could not be reached") from None
        if not 200 <= status < 300:
            raise ModelError(f"the model endpoint answered HTTP {status}")
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ModelError("the model reply is larger than the size limit")
        return _parse(raw)


def _wire_message(message: Message) -> dict[str, Any]:
    if message.role == "tool":
        return {"role": "tool", "tool_call_id": message.tool_call_id, "content": message.content}
    wire: dict[str, Any] = {"role": message.role, "content": message.content}
    if message.tool_calls:
        wire["tool_calls"] = [
            {
                "id": call.id,
                "type": "function",
                "function": {"name": call.name, "arguments": call.arguments},
            }
            for call in message.tool_calls
        ]
    return wire


def _parse(raw: bytes) -> Reply:
    try:
        body = json.loads(raw)
        message = body["choices"][0]["message"]
        tool_calls = tuple(_wire_tool_call(item) for item in message.get("tool_calls") or [])
        total_tokens = int((body.get("usage") or {}).get("total_tokens", 0))
        text = message.get("content") or ""
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise ModelError("the model reply does not have the expected shape") from None
    return Reply(text=str(text), tool_calls=tool_calls, total_tokens=total_tokens)


def _wire_tool_call(item: Any) -> ToolCall:
    """Build one tool call from a wire item; refuse any field that is not a string."""
    try:
        call_id = item["id"]
        name = item["function"]["name"]
        arguments = item["function"]["arguments"]
    except (KeyError, TypeError):
        raise ModelError("the model reply does not have the expected shape") from None
    if not all(isinstance(field, str) for field in (call_id, name, arguments)):
        raise ModelError("the model reply does not have the expected shape")
    return ToolCall(id=call_id, name=name, arguments=arguments)
