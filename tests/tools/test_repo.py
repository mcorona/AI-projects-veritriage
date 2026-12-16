"""The Phase 0 tools: what reaches the sandbox, what a failure looks like, and what is refused."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from veritriage.tools import Tool, ToolError
from veritriage.tools.repo import make_tools
from veritriage.tools.sandbox import Outcome
from veritriage.tools.schema import check_arguments

SUCCESS_WITH_NO_OUTPUT = Outcome(0, "", "")


class FakeRunner:
    """Records every argument list the tools send to the sandbox, and returns a fixed outcome."""

    def __init__(self, outcome: Outcome = SUCCESS_WITH_NO_OUTPUT) -> None:
        self.outcome = outcome
        self.calls: list[tuple[Path, list[str]]] = []

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome:
        self.calls.append((repo, list(argv)))
        return self.outcome


def tool_named(tools: list[Tool], name: str) -> Tool:
    return next(tool for tool in tools if tool.spec.name == name)


def test_read_file_and_search_code_run_in_the_sandbox_with_argument_lists(tmp_path):
    runner = FakeRunner(Outcome(0, "print('hi')\n", ""))
    tools = make_tools(tmp_path, runner)

    content = tool_named(tools, "read_file").run({"path": "src/app.py"})
    tool_named(tools, "search_code").run({"pattern": "eval("})

    assert content == "print('hi')\n"
    repo, read_argv = runner.calls[0]
    assert repo == tmp_path.resolve()
    assert read_argv == ["cat", "--", "/workspace/src/app.py"]
    _, search_argv = runner.calls[1]
    assert search_argv[0] == "rg" and "--fixed-strings" in search_argv
    # The pattern follows "--", so it cannot be read as an option.
    assert search_argv[search_argv.index("--") + 1] == "eval("
    assert search_argv[-1] == "/workspace"


def test_sandbox_failures_are_errors_but_a_search_with_no_match_is_not(tmp_path):
    read = tool_named(make_tools(tmp_path, FakeRunner(Outcome(1, "", "no such file"))), "read_file")
    with pytest.raises(ToolError, match="no such file"):
        read.run({"path": "missing.py"})

    silent = tool_named(make_tools(tmp_path, FakeRunner(Outcome(2, "", ""))), "read_file")
    with pytest.raises(ToolError, match="exit status 2"):  # no stderr still says what happened
        silent.run({"path": "missing.py"})

    no_match = Outcome(1, "", "")  # ripgrep exits 1 when nothing matches
    search = tool_named(make_tools(tmp_path, FakeRunner(no_match)), "search_code")
    assert search.run({"pattern": "absent"}) == "no matches"


def test_run_command_refuses_other_programs_and_option_like_paths(tmp_path):
    runner = FakeRunner()
    run_command = tool_named(make_tools(tmp_path, runner), "run_command")

    with pytest.raises(ToolError):
        run_command.run({"program": "rm", "path": "src"})
    with pytest.raises(ToolError):
        run_command.run({"program": "ls", "path": "-rf"})
    with pytest.raises(ToolError):
        run_command.run({"program": "ls", "path": "../etc"})

    assert runner.calls == []  # nothing reached the sandbox


def test_the_run_command_schema_checks_enum_values_without_a_length_limit(tmp_path):
    schema = tool_named(make_tools(tmp_path, FakeRunner()), "run_command").spec.parameters

    assert check_arguments(schema, {"program": "ls", "path": "app"}) is None
    with pytest.raises(ToolError, match="must be one of"):
        check_arguments(schema, {"program": "slow", "path": "app"})
    with pytest.raises(ToolError, match="missing required"):
        check_arguments(schema, {"path": "app"})
