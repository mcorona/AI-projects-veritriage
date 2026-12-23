"""Adapter for the Anthropic Messages API.

Standard library only, so the adapter adds no dependency. Redirects are not followed, so the API
key is never sent to a host the profile did not name. Replies are size-limited and parsed strictly.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from veritriage.llm.client import Message, ModelError, Reply, ToolCall, ToolSpec
from veritriage.llm.profiles import ResolvedProfile
from veritriage.llm.transport import Transport, default_transport, send, validate_base_url

API_BASE = "https://api.anthropic.com"
API_VERSION = "2026-10-21"
DEFAULT_MAX_TOKENS = 1024


class AnthropicClient:
    """Calls `<base_url>/v1/messages` for one resolved Anthropic profile."""

    def __init__(
        self,
        resolved: ResolvedProfile,
        *,
        base_url: str = API_BASE,
        transport: Transport = default_transport,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        temperature: float | None = 0.0,
    ):
        api_key = resolved.api_key
        if not api_key:
            raise ModelError("the Anthropic profile needs an API key")
        if max_tokens < 1:
            raise ValueError("max_tokens must be at least 1")
        self._resolved = resolved
        self._api_key = api_key
        self._base_url = validate_base_url(base_url)
        self._transport = transport
        self._max_tokens = max_tokens
        self._temperature = temperature

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        system, wire_messages = _wire_messages(messages)
        payload: dict[str, Any] = {
            "model": self._resolved.model,
            "max_tokens": self._max_tokens,
            "messages": wire_messages,
        }
        if system:
            payload["system"] = system
        if self._temperature is not None:
            payload["temperature"] = self._temperature
        if tools:
            payload["tools"] = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.parameters,
                }
                for tool in tools
            ]
            payload["tool_choice"] = {"type": "auto"}
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
            "anthropic-version": API_VERSION,
        }
        raw = send(
            f"{self._base_url}/v1/messages",
            headers,
            json.dumps(payload).encode("utf-8"),
            float(self._resolved.profile.timeout_s),
            self._transport,
        )
        return _parse(raw)


def _wire_messages(messages: Sequence[Message]) -> tuple[str, list[dict[str, Any]]]:
    systems: list[str] = []
    wire: list[dict[str, Any]] = []
    for message in messages:
        if message.role == "system":
            systems.append(message.content)
        elif message.role == "user":
            wire.append({"role": "user", "content": message.content})
        elif message.role == "assistant":
            wire.append({"role": "assistant", "content": _assistant_content(message)})
        else:
            _append_tool_result(wire, message)
    return "\n\n".join(systems), wire


def _assistant_content(message: Message) -> list[dict[str, Any]] | str:
    blocks: list[dict[str, Any]] = []
    if message.content:
        blocks.append({"type": "text", "text": message.content})
    for call in message.tool_calls:
        blocks.append(
            {
                "type": "tool_use",
                "id": call.id,
                "name": call.name,
                "input": _tool_arguments(call.arguments),
            }
        )
    return blocks if blocks else message.content


def _tool_arguments(raw: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        raise ModelError("the tool call arguments are not valid JSON") from None
    if not isinstance(parsed, dict):
        raise ModelError("the tool call arguments must be a JSON object")
    return parsed


def _append_tool_result(wire: list[dict[str, Any]], message: Message) -> None:
    if not message.tool_call_id:
        raise ModelError("a tool result needs a tool_call_id")
    block = {
        "type": "tool_result",
        "tool_use_id": message.tool_call_id,
        "content": message.content,
    }
    last = wire[-1] if wire else None
    if last is not None and last["role"] == "user" and isinstance(last["content"], list):
        last["content"].append(block)
    else:
        wire.append({"role": "user", "content": [block]})


def _parse(raw: bytes) -> Reply:
    try:
        body = json.loads(raw)
        content = body["content"]
        if not isinstance(content, list):
            raise TypeError
        texts: list[str] = []
        calls: list[ToolCall] = []
        for block in content:
            if not isinstance(block, dict):
                raise TypeError
            kind = block.get("type")
            if kind == "text":
                text = block["text"]
                if not isinstance(text, str):
                    raise TypeError
                texts.append(text)
            elif kind == "tool_use":
                calls.append(_reply_tool_call(block))
            else:
                raise TypeError
        usage = body.get("usage") or {}
        total_tokens = int(usage.get("input_tokens", 0)) + int(usage.get("output_tokens", 0))
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise ModelError("the model reply does not have the expected shape") from None
    return Reply(text="".join(texts), tool_calls=tuple(calls), total_tokens=total_tokens)


def _reply_tool_call(block: dict[str, Any]) -> ToolCall:
    call_id = block.get("id")
    name = block.get("name")
    arguments = block.get("input")
    if not isinstance(call_id, str) or not isinstance(name, str) or not isinstance(arguments, dict):
        raise ModelError("the model reply does not have the expected shape")
    raw = json.dumps(arguments, separators=(",", ":"), sort_keys=True)
    return ToolCall(id=call_id, name=name, arguments=raw)
