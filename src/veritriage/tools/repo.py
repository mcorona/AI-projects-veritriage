"""The three Phase 0 tools. Each runs its program inside the sandbox, never on the host."""

from __future__ import annotations

from pathlib import Path

from veritriage.tools import Tool
from veritriage.tools.sandbox import Runner

REPO_MOUNT = "/workspace"
ALLOWED_PROGRAMS = ("ls", "wc")


def make_tools(root: Path, runner: Runner) -> list[Tool]:
    """The tools for one repository. `root` is the directory the sandbox mounts."""
    raise NotImplementedError
