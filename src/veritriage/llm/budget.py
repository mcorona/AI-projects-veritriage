"""The spending guard: every measured call to a paid model goes through it (ADR-010, ADR-011).

Before each call it writes the most that call can cost to a ledger on disk, and it refuses the call
if that amount would pass the cap. A reply replaces the amount with the real cost. A call that
fails, or a run that is killed midway, keeps the full amount, because it may have been billed.

The worst case assumes that a token never covers less than one byte of the request, and that the
thinking sent back from an earlier turn is no longer than the output limit. A bill above that bound
proves an assumption wrong, so the ledger then refuses every later call.

The guard counts only what its ledger holds. Deleting the ledger, or using another one, starts again
from zero, so a paid run also needs a spending limit at the provider.
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit
from uuid import uuid4

from veritriage.llm.anthropic import DEFAULT_MAX_TOKENS, AnthropicClient
from veritriage.llm.client import Message, Reply, ToolSpec, UnfinishedReply, Usage
from veritriage.llm.openai_compat import OpenAICompatClient
from veritriage.llm.profiles import ResolvedProfile
from veritriage.llm.transport import Transport, default_transport

HIDDEN_INPUT_TOKENS = 1_000  # room for the tokens the API adds to a request on its own


class BudgetError(RuntimeError):
    """A paid call was refused, or its cost cannot be accounted for."""


@dataclass(frozen=True)
class Price:
    """US dollars per million tokens, for prompts of up to `longest_prompt` tokens."""

    input: Decimal
    output: Decimal
    longest_prompt: int = 1_000_000

    def cost(self, usage: Usage) -> Decimal:
        total = self.input * usage.input_tokens + self.output * usage.output_tokens
        return total / 1_000_000


# Read on 2026-12-23 from https://platform.claude.com/docs/en/about-claude/pricing and on 2026-12-26
# from https://api-docs.deepseek.com/quick_start/pricing. Check both pages before each paid run.
# DeepSeek is counted at its peak price without the cache discount, so its real bill can be lower.
# Qwen has no entry: it runs on the author's machine, so there is no bill to cap (ADR-011).
PRICES = {
    "claude-sonnet-5-6": Price(input=Decimal(2), output=Decimal(10)),
    "claude-opus-5-6": Price(input=Decimal(4), output=Decimal(20)),
    "claude-haiku-5-5": Price(
        input=Decimal("0.10"), output=Decimal("0.50"), longest_prompt=100_000
    ),
    "deepseek-flash": Price(input=Decimal("0.30"), output=Decimal("1.20")),
}


class Ledger:
    """What each call cost, as JSON lines: first its worst case, then its real cost."""

    def __init__(self, file: TextIO, path: Path) -> None:
        self._file = file
        self._path = path
        self._pid = os.getpid()
        self._amounts: dict[str, Decimal] = {}
        self._bound_failed = False
        file.seek(0)
        for number, line in enumerate(file, start=1):
            self._count(*_read_entry(line, number))

    @property
    def spent(self) -> Decimal:
        return sum(self._amounts.values(), Decimal(0))

    def require_usable(self) -> None:
        """Refuse to go on when this object no longer tells the whole story of what was spent."""
        if os.getpid() != self._pid:
            raise BudgetError("the spending ledger belongs to another process")
        if not self._is_still_at_its_path():
            raise BudgetError("the spending ledger was moved or replaced during the run")
        if self._bound_failed:
            raise BudgetError("a call cost more than its worst case; review the bound")

    def _is_still_at_its_path(self) -> bool:
        try:
            return os.path.samestat(os.fstat(self._file.fileno()), os.stat(self._path))
        except FileNotFoundError:
            return False

    def write(self, call: str, amount: Decimal, **details: int) -> None:
        """Record an amount on disk before anything else happens."""
        self._file.write(json.dumps({"call": call, "usd": str(amount), **details}) + "\n")
        self._file.flush()
        os.fsync(self._file.fileno())
        self._count(call, amount)

    def _count(self, call: str, amount: Decimal) -> None:
        self._bound_failed |= amount > self._amounts.get(call, amount)
        self._amounts[call] = amount


def _read_entry(line: str, number: int) -> tuple[str, Decimal]:
    """Read one entry; a damaged one is an error, because its amount would otherwise be lost."""
    try:
        entry = json.loads(line)
        call, usd = entry["call"], entry["usd"]
        if not isinstance(call, str) or not isinstance(usd, str) or not line.endswith("\n"):
            raise TypeError
        amount = Decimal(usd)
        if not amount.is_finite() or amount <= 0:  # no call is free
            raise ValueError
    except (ValueError, KeyError, TypeError, InvalidOperation):
        raise BudgetError(f"the spending ledger is damaged at line {number}") from None
    return call, amount


class CappedClient:
    """A paid chat client that cannot spend past its cap. Build it with `open_paid_client`."""

    def __init__(
        self,
        client: AnthropicClient | OpenAICompatClient,
        ledger: Ledger,
        *,
        price: Price,
        cap: Decimal,
    ) -> None:
        self._client = client
        self._ledger = ledger
        self._price = price
        self._cap = cap
        self._one_call = threading.Lock()
        self._thinking: dict[str, int] = {}  # the reasoning of each reply, and its output tokens

    @property
    def spent(self) -> Decimal:
        """US dollars charged to the ledger so far, by this run and earlier ones."""
        return self._ledger.spent

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        """Make one call at a time, so two threads cannot both count on the same money."""
        with self._one_call:
            self._ledger.require_usable()
            worst_case = self._worst_case(messages, tools)
            if self.spent + worst_case > self._cap:
                raise BudgetError(
                    f"the next call could cost ${worst_case} and pass the ${self._cap} cap; "
                    f"${self.spent} is already charged"
                )
            call = str(uuid4())
            self._ledger.write(call, worst_case)
            try:
                reply = self._client.complete(messages, tools)
            except UnfinishedReply as cut:
                self._settle(call, cut.usage)
                raise
            self._settle(call, reply.usage)
            if reply.reasoning is not None and reply.usage is not None:
                self._thinking[reply.reasoning] = reply.usage.output_tokens
            return reply

    def _settle(self, call: str, usage: Usage | None) -> None:
        """Replace the worst case with the real cost, when the provider reported one."""
        # No real call has an empty prompt, so a bill without input tokens is not believed.
        if usage is not None and usage.input_tokens > 0:
            self._ledger.write(call, self._price.cost(usage), **asdict(usage))
            self._ledger.require_usable()

    def _worst_case(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Decimal:
        most_input = len(self._client.request_body(messages, tools)) + HIDDEN_INPUT_TOKENS
        # Replayed thinking is billed at its full length, which its blocks do not show. It was part
        # of the output of an earlier call, so that output bounds it, or the limit if it is unknown.
        most_input += sum(
            self._thinking.get(message.reasoning, self._client.max_tokens)
            for message in messages
            if message.reasoning is not None
        )
        if most_input > self._price.longest_prompt:
            raise BudgetError("the prompt may be longer than its price allows")
        return self._price.cost(Usage(most_input, self._client.max_tokens))


def _build_client(
    resolved: ResolvedProfile, *, max_tokens: int, effort: str | None, transport: Transport
) -> AnthropicClient | OpenAICompatClient:
    kind = resolved.profile.kind
    if kind == "anthropic":
        return AnthropicClient(resolved, max_tokens=max_tokens, effort=effort, transport=transport)
    if kind != "openai_compat":
        raise BudgetError(f"the guard has no adapter for a {kind} profile")
    if urlsplit(resolved.base_url or "").scheme != "https":
        raise BudgetError("a paid endpoint must use https, so its key never travels in clear text")
    return OpenAICompatClient(
        resolved, max_tokens=max_tokens, effort=effort, transport=transport, capped=True
    )


@contextmanager
def open_paid_client(
    resolved: ResolvedProfile,
    ledger: Path,
    cap: Decimal,
    *,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    effort: str | None = None,
    transport: Transport = default_transport,
) -> Iterator[CappedClient]:
    """Yield a client that shares one cap across every run that uses the same ledger file."""
    if not cap.is_finite() or cap <= 0:
        raise ValueError("the cap must be a positive amount")
    price = PRICES.get(resolved.model)
    if price is None:
        raise BudgetError(f"no price is known for the model {resolved.model!r}")
    client = _build_client(resolved, max_tokens=max_tokens, effort=effort, transport=transport)
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.open("a+", encoding="utf-8") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BudgetError("the spending ledger is in use by another run") from None
        yield CappedClient(client, Ledger(file, ledger.absolute()), price=price, cap=cap)
