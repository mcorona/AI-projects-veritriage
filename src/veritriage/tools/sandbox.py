"""Run one program inside the sandbox and return what it printed.

The program is an argument list, never a shell string, so nothing the model wrote can become shell
syntax. The repository is mounted read-only at /workspace by `sandbox/run.sh`.
"""

from __future__ import annotations

import logging
import os
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import uuid4

from veritriage.tools import ToolError

# A judgment, not a measurement: 20 s was too short on CI runners (ADR-006, 2026-12-24 amendment).
DEFAULT_TIMEOUT_S = 60
REMOVE_TIMEOUT_S = 10

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Outcome:
    returncode: int
    stdout: str
    stderr: str


class Runner(Protocol):
    """Runs an argument list against a repository. The tools depend on this, not on subprocess."""

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome: ...


class SandboxRunner:
    """Runs `<script> <repo> <argv...>`, where `script` is `sandbox/run.sh`.

    Killing the script stops only the Docker client, so each run names its container and removes it
    after a timeout. The log records the program and its duration, never its arguments.
    """

    def __init__(self, script: Path, timeout_s: int = DEFAULT_TIMEOUT_S) -> None:
        self._script = script
        self._timeout_s = timeout_s

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome:
        command = [str(self._script), str(repo.resolve()), *argv]
        container = f"veritriage-{uuid4()}"
        started = time.monotonic()
        try:
            done = subprocess.run(
                command,
                capture_output=True,
                timeout=self._timeout_s,
                check=False,
                env={**os.environ, "VERITRIAGE_SANDBOX_NAME": container},
            )
        except subprocess.TimeoutExpired:
            left = "" if _remove(container) else " and its container may still run"
            raise ToolError(
                f"the sandboxed command timed out after {self._timeout_s} s{left}"
            ) from None
        finally:
            logger.info("%s: %.1f s", argv[0], time.monotonic() - started)
        return Outcome(
            returncode=done.returncode,
            stdout=done.stdout.decode("utf-8", "replace"),
            stderr=done.stderr.decode("utf-8", "replace"),
        )


def _remove(container: str) -> bool:
    """Force-remove one container; False when Docker refuses, hangs, or is not installed."""
    try:
        done = subprocess.run(
            ["docker", "rm", "--force", container],
            capture_output=True,
            timeout=REMOVE_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0
