"""Tools the agents can call.

Every tool that touches untrusted repository content runs inside the sandbox (`sandbox/`), never
on the host. Phase 0 adds three: read a file, search the code, and run a command. Phase 1 wraps the
security scanners (Semgrep, gitleaks, osv-scanner) in an MCP server.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from veritriage.llm.client import ToolSpec


class ToolError(Exception):
    """A tool refused its input or failed. The message goes back to the model as `error: ...`."""


@dataclass(frozen=True)
class Tool:
    """A tool the loop can run: its spec for the model, and the function that does the work.

    `evidence`, when set, maps a successful output to the finding keys it shows (ADR-007). The loop
    records them in the trace from the full output, before it clips what the model reads.
    """

    spec: ToolSpec
    run: Callable[[dict[str, Any]], str]
    evidence: Callable[[str], tuple[str, ...]] | None = None
