"""The sandbox runner: the argument list arrives intact, and a runaway command cannot hang."""

from __future__ import annotations

import pytest

from veritriage.tools import ToolError
from veritriage.tools.sandbox import SandboxRunner


def test_the_sandbox_runner_passes_argv_as_a_list_and_returns_the_exit_code(tmp_path):
    # A stand-in for sandbox/run.sh: it prints each argument on its own line, then exits 7.
    script = tmp_path / "fake-run.sh"
    script.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 7\n')
    script.chmod(0o755)
    repo = tmp_path / "repo"
    repo.mkdir()
    hostile = "a; rm -rf /"

    outcome = SandboxRunner(script, timeout_s=10).run(repo, ["ls", "--", hostile])

    assert outcome.returncode == 7
    assert outcome.stdout.splitlines() == [str(repo.resolve()), "ls", "--", hostile]


def test_a_command_that_outlives_its_timeout_is_a_tool_error(tmp_path):
    script = tmp_path / "slow-run.sh"
    script.write_text("#!/bin/sh\nsleep 5\n")
    script.chmod(0o755)

    with pytest.raises(ToolError, match="timed out"):
        SandboxRunner(script, timeout_s=1).run(tmp_path, ["ls"])
