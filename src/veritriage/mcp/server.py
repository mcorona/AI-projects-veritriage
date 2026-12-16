"""The MCP server for one repository: scanner tools whose every scan runs in the sandbox.

Design (ADR-004): the SDK's low-level `Server`, not `MCPServer`. The high-level server drops unknown
arguments and coerces "7" and true into integers; the low-level one hands over the raw arguments,
so `veritriage.tools.schema.check_arguments` stays the one validator for every tool call.

Phase 1 lab: the author writes `build_server`. Its contract is `tests/mcp/test_server.py`.
"""

from __future__ import annotations

from pathlib import Path

from mcp.server.lowlevel import Server

from veritriage.tools.sandbox import Runner

MAX_OUTPUT_CHARS = 2_000_000
"""Scanner output longer than this is refused before parsing; the fix is a narrower path."""


def build_server(root: Path, runner: Runner) -> Server:
    """The MCP server for the repository at `root`; every scan runs through `runner`."""
    raise NotImplementedError("Phase 1 lab: the author writes this; tests/mcp/test_server.py")
