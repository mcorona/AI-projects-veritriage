"""The three Phase 0 tools. Each runs its program inside the sandbox, never on the host."""

from __future__ import annotations

from functools import partial
from pathlib import Path
from typing import Any

from veritriage.llm.client import ToolSpec
from veritriage.tools import Tool, ToolError
from veritriage.tools.paths import confine
from veritriage.tools.sandbox import Outcome, Runner

REPO_MOUNT = "/workspace"
ALLOWED_PROGRAMS = ("ls", "wc")
MAX_DETAIL_CHARS = 200

_READ_FILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"path": {"type": "string", "maxLength": 255}},
    "required": ["path"],
    "additionalProperties": False,
}
_SEARCH_CODE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"pattern": {"type": "string", "maxLength": 200}},
    "required": ["pattern"],
    "additionalProperties": False,
}
_RUN_COMMAND_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "program": {"type": "string", "enum": list(ALLOWED_PROGRAMS)},
        "path": {"type": "string", "maxLength": 255},
    },
    "required": ["program", "path"],
    "additionalProperties": False,
}


def make_tools(root: Path, runner: Runner) -> list[Tool]:
    """The tools for one repository. `root` is the directory the sandbox mounts."""
    repo = root.resolve()
    return [
        Tool(
            spec=ToolSpec(
                name="read_file",
                description="Read one text file. The path is relative to the repository root.",
                parameters=_READ_FILE_SCHEMA,
            ),
            run=partial(_read_file, repo, runner),
        ),
        Tool(
            spec=ToolSpec(
                name="search_code",
                description="Find a fixed string in the repository and return matching lines.",
                parameters=_SEARCH_CODE_SCHEMA,
            ),
            run=partial(_search_code, repo, runner),
        ),
        Tool(
            spec=ToolSpec(
                name="run_command",
                description=f"Run one of {', '.join(ALLOWED_PROGRAMS)} on one path.",
                parameters=_RUN_COMMAND_SCHEMA,
            ),
            run=partial(_run_command, repo, runner),
        ),
    ]


def _read_file(root: Path, runner: Runner, arguments: dict[str, Any]) -> str:
    relative = confine(root, arguments["path"])
    return _checked(runner.run(root, ["cat", "--", f"{REPO_MOUNT}/{relative}"]), "cat")


def _search_code(root: Path, runner: Runner, arguments: dict[str, Any]) -> str:
    argv = [
        "rg",
        "--fixed-strings",
        "--line-number",
        "--no-heading",
        "--color",
        "never",
        "--",
        arguments["pattern"],
        REPO_MOUNT,
    ]
    outcome = runner.run(root, argv)
    if outcome.returncode == 1:  # ripgrep exits 1 when no line matches
        return "no matches"
    return _checked(outcome, "rg")


def _run_command(root: Path, runner: Runner, arguments: dict[str, Any]) -> str:
    program = arguments["program"]
    if program not in ALLOWED_PROGRAMS:
        raise ToolError(f"program must be one of: {', '.join(ALLOWED_PROGRAMS)}")
    if arguments["path"].startswith("-"):
        raise ToolError("path must not start with '-'")
    relative = confine(root, arguments["path"])
    return _checked(runner.run(root, [program, "--", f"{REPO_MOUNT}/{relative}"]), program)


def _checked(outcome: Outcome, program: str) -> str:
    if outcome.returncode != 0:
        detail = outcome.stderr.strip()[:MAX_DETAIL_CHARS] or f"exit status {outcome.returncode}"
        raise ToolError(f"{program} failed: {detail}")
    return outcome.stdout
