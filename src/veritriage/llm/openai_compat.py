"""Adapter for OpenAI-compatible chat endpoints: misAIPower (OmniRoute) and LM Studio.

Standard library only, so the adapter adds no dependency. Redirects are not followed, so the API
key is never sent to a host the profile did not name. Replies are size-limited and parsed strictly.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from veritriage.llm.client import Message, ModelError, Reply, ToolSpec
from veritriage.llm.profiles import ResolvedProfile

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
ALLOWED_SCHEMES = ("http", "https")

# (url, headers, body, timeout in seconds) -> (HTTP status, raw reply bytes)
Transport = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]


def _default_transport(
    url: str, headers: dict[str, str], body: bytes, timeout_s: float
) -> tuple[int, bytes]:
    raise NotImplementedError


class OpenAICompatClient:
    """Calls `<base_url>/chat/completions` for one resolved profile."""

    def __init__(self, resolved: ResolvedProfile, *, transport: Transport = _default_transport):
        raise NotImplementedError

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        raise NotImplementedError


def _wire_message(message: Message) -> dict[str, Any]:
    raise NotImplementedError
