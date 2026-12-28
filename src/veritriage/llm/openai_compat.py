"""Adapter for OpenAI-compatible chat endpoints: OmniRoute, LM Studio, and the DeepSeek API.

Standard library only, so the adapter adds no dependency. Redirects are not followed, so the API
key is never sent to a host the profile did not name. Replies are size-limited and parsed strictly.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from veritriage.llm.client import (
    Message,
    ModelError,
    Reply,
    ToolCall,
    ToolSpec,
    UnfinishedReply,
    Usage,
    text_or_none,
)
from veritriage.llm.profiles import ResolvedProfile
from veritriage.llm.transport import (
    MAX_RESPONSE_BYTES,
    Transport,
    default_transport,
    send,
    validate_base_url,
)

__all__ = ["MAX_RESPONSE_BYTES", "OpenAICompatClient"]

# https://api-docs.deepseek.com/api/create-chat-completion
FINISHED = ("stop", "tool_calls")
UNFINISHED = ("length", "content_filter")
INTERRUPTED = ("insufficient_system_resource", "aborted")  # by the provider, not by the model


class OpenAICompatClient:
    """Calls `<base_url>/chat/completions` for one resolved profile."""

    def __init__(
        self,
        resolved: ResolvedProfile,
        *,
        transport: Transport = default_transport,
        max_tokens: int | None = None,
        effort: str | None = None,
        capped: bool = False,
    ):
        """`capped` says that the caller is the spending guard; a paid profile needs it."""
        if resolved.profile.paid and not capped:
            raise ModelError("a paid profile must be opened with open_paid_client")
        if max_tokens is not None and max_tokens < 1:
            raise ValueError("max_tokens must be at least 1")
        self._resolved = resolved
        self._base_url = validate_base_url(resolved.base_url or "")
        self._transport = transport
        self.max_tokens = max_tokens
        self._effort = effort

    def request_body(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> bytes:
        """The exact body `complete` sends, so a caller can bound its cost before it is sent."""
        payload: dict[str, Any] = {
            "model": self._resolved.model,
            "messages": [_wire_message(message) for message in messages],
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters,
                    },
                }
                for tool in tools
            ]
            payload["tool_choice"] = "auto"
        if self.max_tokens is not None:
            payload["max_tokens"] = self.max_tokens
        if self._effort is not None:
            payload["reasoning_effort"] = self._effort
        return json.dumps(payload).encode("utf-8")

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        body = self.request_body(messages, tools)
        headers = {"Content-Type": "application/json"}
        if self._resolved.api_key:
            headers["Authorization"] = f"Bearer {self._resolved.api_key}"
        raw = send(
            f"{self._base_url}/chat/completions",
            headers,
            body,
            float(self._resolved.profile.timeout_s),
            self._transport,
        )
        return _parse(raw, must_say_finished=self._resolved.profile.paid)


def _wire_message(message: Message) -> dict[str, Any]:
    if message.role == "tool":
        return {"role": "tool", "tool_call_id": message.tool_call_id, "content": message.content}
    wire: dict[str, Any] = {"role": message.role, "content": message.content}
    if message.reasoning is not None:
        wire["reasoning_content"] = message.reasoning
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


def _parse(raw: bytes, *, must_say_finished: bool) -> Reply:
    try:
        body = json.loads(raw)
        choice = body["choices"][0]
        message = choice["message"]
        tool_calls = tuple(_wire_tool_call(item) for item in message.get("tool_calls") or [])
        counts = body.get("usage") or {}
        total_tokens = int(counts.get("total_tokens", 0))
        text = message.get("content") or ""
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise ModelError("the model reply does not have the expected shape") from None
    reason, usage, model = choice.get("finish_reason"), _usage(counts), body.get("model")
    if reason in UNFINISHED:
        raise UnfinishedReply(reason, usage, text_or_none(model))
    _require_known_end(reason, must_say_finished)
    return Reply(
        text=str(text),
        tool_calls=tool_calls,
        total_tokens=total_tokens,
        usage=usage,
        reasoning=text_or_none(message.get("reasoning_content")),
        model=text_or_none(model),
    )


def _require_known_end(reason: Any, must_say_finished: bool) -> None:
    """Refuse a cut-off reply. Local servers may give no reason or their own; a paid API may not."""
    if reason in INTERRUPTED:
        raise ModelError(f"the model reply did not finish: {reason}")
    if must_say_finished and reason not in FINISHED:
        raise ModelError("the model reply did not finish for a known reason")


def _usage(counts: dict[str, Any]) -> Usage | None:
    """Split the tokens, or return None: local servers and gateways may not report both counts."""
    pair = (counts.get("prompt_tokens"), counts.get("completion_tokens"))
    if any(type(count) is not int or count < 0 for count in pair):
        return None
    return Usage(*pair)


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
