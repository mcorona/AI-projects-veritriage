"""Run one program inside the sandbox and return what it printed.

The program is an argument list, never a shell string, so nothing the model wrote can become shell
syntax. The repository is mounted read-only at /workspace by `sandbox/run.sh`.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

DEFAULT_TIMEOUT_S = 20


@dataclass(frozen=True)
class Outcome:
    returncode: int
    stdout: str
    stderr: str


class Runner(Protocol):
    """Runs an argument list against a repository. The tools depend on this, not on subprocess."""

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome: ...


class SandboxRunner:
    """Runs `<script> <repo> <argv...>`, where `script` is `sandbox/run.sh`."""

    def __init__(self, script: Path, timeout_s: int = DEFAULT_TIMEOUT_S) -> None:
        raise NotImplementedError

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome:
        raise NotImplementedError
