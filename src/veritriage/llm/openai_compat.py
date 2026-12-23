"""Adapter for OpenAI-compatible chat endpoints: misAIPower (OmniRoute) and LM Studio.

Standard library only, so the adapter adds no dependency. Redirects are not followed, so the API
key is never sent to a host the profile did not name. Replies are size-limited and parsed strictly.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from veritriage.llm.client import Message, ModelError, Reply, ToolCall, ToolSpec
from veritriage.llm.profiles import ResolvedProfile
from veritriage.llm.transport import (
    MAX_RESPONSE_BYTES,
    Transport,
    default_transport,
    send,
    validate_base_url,
)

__all__ = ["MAX_RESPONSE_BYTES", "OpenAICompatClient"]


class OpenAICompatClient:
    """Calls `<base_url>/chat/completions` for one resolved profile."""

    def __init__(self, resolved: ResolvedProfile, *, transport: Transport = default_transport):
        self._resolved = resolved
        self._base_url = validate_base_url(resolved.base_url or "")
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
        raw = send(
            f"{self._base_url}/chat/completions",
            headers,
            json.dumps(payload).encode("utf-8"),
            float(self._resolved.profile.timeout_s),
            self._transport,
        )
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
