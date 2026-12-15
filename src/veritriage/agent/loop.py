"""The Phase 0 agent loop: call the model, run the tools it asks for, stop on a budget, trace it all.

No framework. The design and the threat note are in README.md in this folder.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from veritriage.llm.client import ChatClient
from veritriage.tools import Tool
from veritriage.trace import TraceWriter

Outcome = Literal["finished", "step_budget", "token_budget"]


@dataclass(frozen=True)
class Budget:
    """Limits on one run. A step is one model call; tokens are the gateway's reported totals."""

    max_steps: int
    max_tokens: int


@dataclass(frozen=True)
class RunResult:
    outcome: Outcome
    answer: str
    steps: int
    tokens: int


def run_agent(
    client: ChatClient,
    tools: Sequence[Tool],
    task: str,
    budget: Budget,
    trace: TraceWriter,
) -> RunResult:
    """Run the loop until the model answers without a tool call, or a budget ends the run."""
    raise NotImplementedError
