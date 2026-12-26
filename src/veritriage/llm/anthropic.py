"""Adapter for the Anthropic Messages API.

Standard library only, so the adapter adds no dependency. Redirects are not followed, so the API
key is never sent to a host the profile did not name. Replies are size-limited and parsed strictly.

The API bills a reply before this adapter can refuse it. A caller that enforces a spending cap must
charge the worst case for every call that raises `ModelError`.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from veritriage.llm.client import (
    Message,
    ModelError,
    Reply,
    ToolCall,
    ToolSpec,
    Usage,
    text_or_none,
)
from veritriage.llm.profiles import ResolvedProfile
from veritriage.llm.transport import Transport, default_transport, send, validate_base_url

API_BASE = "https://api.anthropic.com"
# This version answers 400 to `temperature`, `top_p` and `top_k`, so the adapter never sends them:
# https://platform.claude.com/docs/en/api/migration-2026-10-21
API_VERSION = "2026-10-21"
DEFAULT_MAX_TOKENS = 4096  # thinking counts toward this limit
FINISHED = ("end_turn", "stop_sequence", "tool_use")
UNFINISHED = (
    "max_tokens",
    "model_context_window_exceeded",
    "pause_turn",
    "refusal",
    "schema_enforcement_failed",
)
THINKING = ("thinking", "redacted_thinking")
CACHED_TOKENS = ("cache_creation_input_tokens", "cache_read_input_tokens")


class AnthropicClient:
    """Calls `<base_url>/v1/messages` for one resolved Anthropic profile."""

    def __init__(
        self,
        resolved: ResolvedProfile,
        *,
        base_url: str = API_BASE,
        transport: Transport = default_transport,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        effort: str | None = None,
    ):
        api_key = resolved.api_key
        if not api_key:
            raise ModelError("the Anthropic profile needs an API key")
        if not (api_key.isascii() and api_key.isprintable()):
            raise ModelError("the Anthropic API key is not valid")  # http.client would print it
        if max_tokens < 1:
            raise ValueError("max_tokens must be at least 1")
        self._resolved = resolved
        self._api_key = api_key
        self._base_url = _private_base_url(base_url)
        self._transport = transport
        self.max_tokens = max_tokens
        self._effort = effort

    def request_body(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> bytes:
        """The exact body `complete` sends, so a caller can bound its cost before it is sent."""
        system, wire_messages = _wire_messages(messages)
        payload: dict[str, Any] = {
            "model": self._resolved.model,
            "max_tokens": self.max_tokens,
            "messages": wire_messages,
        }
        if system:
            payload["system"] = system
        if self._effort is not None:
            payload["output_config"] = {"effort": self._effort}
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
        return json.dumps(payload).encode("utf-8")

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        body = self.request_body(messages, tools)
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
            "anthropic-version": API_VERSION,
        }
        raw = send(
            f"{self._base_url}/v1/messages",
            headers,
            body,
            float(self._resolved.profile.timeout_s),
            self._transport,
        )
        return _parse(raw)


def _private_base_url(url: str) -> str:
    """Require https, so the key never travels in clear text."""
    base_url = validate_base_url(url)
    if urlsplit(base_url).scheme != "https":
        raise ModelError("the Anthropic base URL must use https")
    return base_url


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
    if message.reasoning is not None:  # the whole earlier reply, thinking included, as it came
        return _decoded(message.reasoning, list)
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
    body = _decoded(raw, dict)
    _require_finished(body.get("stop_reason"))
    usage = _usage(_typed(body.get("usage"), dict))
    content = _typed(body.get("content"), list)
    text, calls = _read_content(content)
    has_thinking = any(block["type"] in THINKING for block in content)
    return Reply(
        text=text,
        tool_calls=calls,
        total_tokens=usage.input_tokens + usage.output_tokens,
        usage=usage,
        reasoning=json.dumps(content) if has_thinking else None,
        model=text_or_none(body.get("model")),
    )


def _decoded[T](raw: bytes | str, kind: type[T]) -> T:
    try:
        return _typed(json.loads(raw), kind)
    except (ValueError, RecursionError):
        raise _shape_error() from None


def _shape_error() -> ModelError:
    return ModelError("the model reply does not have the expected shape")


def _typed[T](value: Any, kind: type[T]) -> T:
    """Return a reply field that has exactly the documented type; a bool is not an int here."""
    if type(value) is not kind:
        raise _shape_error()
    return value


def _require_finished(stop_reason: Any) -> None:
    """Refuse a cut-off or refused reply: its content is partial, whatever it looks like."""
    if stop_reason in FINISHED:
        return
    reason = stop_reason if stop_reason in UNFINISHED else "unknown stop reason"
    raise ModelError(f"the model reply did not finish: {reason}")


def _usage(usage: dict[str, Any]) -> Usage:
    if any(usage.get(field) for field in CACHED_TOKENS):
        # The adapter never asks for caching, and `Usage` has no place for a third price.
        raise ModelError("the model reply bills cached tokens, which are not supported")
    counts = Usage(
        input_tokens=_typed(usage.get("input_tokens"), int),
        output_tokens=_typed(usage.get("output_tokens"), int),
    )
    if min(counts.input_tokens, counts.output_tokens) < 0:
        raise _shape_error()
    return counts


def _read_content(content: list[Any]) -> tuple[str, tuple[ToolCall, ...]]:
    """Join the text blocks and collect the tool calls; thinking is never part of the answer."""
    blocks = [_typed(block, dict) for block in content]
    kinds = [block.get("type") for block in blocks]
    if any(kind not in ("text", "tool_use", *THINKING) for kind in kinds):
        raise _shape_error()
    texts = [_typed(block.get("text"), str) for block in blocks if block["type"] == "text"]
    calls = [_reply_tool_call(block) for block in blocks if block["type"] == "tool_use"]
    return "".join(texts), tuple(calls)


def _reply_tool_call(block: dict[str, Any]) -> ToolCall:
    arguments = _typed(block.get("input"), dict)
    return ToolCall(
        id=_typed(block.get("id"), str),
        name=_typed(block.get("name"), str),
        arguments=json.dumps(arguments, separators=(",", ":"), sort_keys=True),
    )
