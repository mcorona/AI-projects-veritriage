"""The model interface the agent loop depends on.

Provider SDKs and wire formats stay in this package. The loop sees only the types below, so a new
provider adds one adapter and changes nothing in the agent. See ADR-003.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol


class ModelError(RuntimeError):
    """A model call failed, or the reply does not have the expected shape.

    The message never contains the API key or the body of the reply.
    """


@dataclass(frozen=True)
class ToolSpec:
    """A tool as the model sees it: a name, a description and a JSON Schema for its arguments."""

    name: str
    description: str
    parameters: dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    """One tool call the model asked for. `arguments` is the raw JSON text the model produced."""

    id: str
    name: str
    arguments: str


@dataclass(frozen=True)
class Message:
    """One entry of the conversation. Instructions and untrusted content use separate roles.

    `reasoning` is `Reply.reasoning`, handed back to the provider that wrote it.
    """

    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None
    reasoning: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Usage:
    """The tokens one call was billed for. Input and output are separate: their prices differ."""

    input_tokens: int
    output_tokens: int


@dataclass(frozen=True)
class Reply:
    """What the model returned: its text, the tool calls it asked for, and the tokens it used.

    `usage` is None when the adapter cannot split the total, so an unknown cost never reads as zero.
    `reasoning` is opaque: some providers refuse the next turn unless it comes back unchanged. It is
    not part of the answer and never enters a trace. `model` is the name the provider reported.
    """

    text: str
    tool_calls: tuple[ToolCall, ...]
    total_tokens: int
    usage: Usage | None = None
    reasoning: str | None = field(default=None, repr=False)
    model: str | None = None


class UnfinishedReply(ModelError):
    """The model itself stopped early: at its output limit, at its context limit, or by refusing.

    Any other `ModelError` is a failure of the endpoint or of the adapter, not of the model.
    """

    def __init__(self, reason: str, usage: Usage | None, model: str | None) -> None:
        super().__init__(f"the model reply did not finish: {reason}")
        self.usage = usage
        self.model = model


def text_or_none(value: Any) -> str | None:
    """An optional reply field: anything but a string counts as absent."""
    return value if isinstance(value, str) else None


class ChatClient(Protocol):
    """Anything that can complete a conversation with a list of tools available."""

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply: ...
