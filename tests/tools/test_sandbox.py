"""The sandbox runner: the argument list arrives intact, and a runaway command cannot hang."""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path

import pytest

from veritriage.tools import ToolError
from veritriage.tools.sandbox import DEFAULT_TIMEOUT_S, SandboxRunner

RUN_SH = Path(__file__).resolve().parents[2] / "sandbox" / "run.sh"


def executable(path: Path, body: str) -> Path:
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    return path


def fake_docker(tmp_path: Path, monkeypatch, *, run: str, rm: str = "exit 0") -> Path:
    """Put a stand-in `docker` first on PATH. It logs each call, then runs the given shell line."""
    log = tmp_path / "docker.log"
    executable(
        tmp_path / "docker",
        f'printf "%s\\n" "$*" >> "{log}"\ncase "$1" in run) {run} ;; rm) {rm} ;; esac',
    )
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")
    return log


def container_name(run_call: str) -> str:
    words = run_call.split()
    return words[words.index("--name") + 1]


def test_the_sandbox_runner_passes_argv_as_a_list_and_returns_the_exit_code(tmp_path):
    # A stand-in for sandbox/run.sh: it prints each argument on its own line, then exits 7.
    script = executable(tmp_path / "fake-run.sh", 'printf "%s\\n" "$@"\nexit 7')
    repo = tmp_path / "repo"
    repo.mkdir()
    hostile = "a; rm -rf /"

    outcome = SandboxRunner(script, timeout_s=10).run(repo, ["ls", "--", hostile])

    assert outcome.returncode == 7
    assert outcome.stdout.splitlines() == [str(repo.resolve()), "ls", "--", hostile]


def test_the_default_time_limit_is_60_seconds():
    assert DEFAULT_TIMEOUT_S == 60


def test_a_timeout_names_the_limit_and_removes_the_container_it_started(
    tmp_path, monkeypatch, capfd
):
    log = fake_docker(tmp_path, monkeypatch, run="exec sleep 30", rm='echo "removed $3"')

    with pytest.raises(ToolError, match=r"^the sandboxed command timed out after 1 s$"):
        SandboxRunner(RUN_SH, timeout_s=1).run(tmp_path, ["ls"])

    run_call, rm_call = log.read_text().splitlines()
    assert rm_call == f"rm --force {container_name(run_call)}"
    assert capfd.readouterr().out == ""  # an MCP server on stdio speaks its protocol there


@pytest.mark.parametrize("rm", ["exit 1", "exec sleep 30"], ids=["refused", "stuck"])
def test_a_container_that_cannot_be_removed_is_reported(tmp_path, monkeypatch, rm):
    fake_docker(tmp_path, monkeypatch, run="exec sleep 30", rm=rm)
    monkeypatch.setattr("veritriage.tools.sandbox.REMOVE_TIMEOUT_S", 1)

    with pytest.raises(ToolError, match="timed out after 1 s and its container may still run"):
        SandboxRunner(RUN_SH, timeout_s=1).run(tmp_path, ["ls"])


def test_a_host_without_docker_still_reports_the_timeout(tmp_path, monkeypatch):
    script = executable(tmp_path / "slow-run.sh", "exec /bin/sleep 30")
    monkeypatch.setenv("PATH", str(tmp_path))

    with pytest.raises(ToolError, match="timed out after 1 s and its container may still run"):
        SandboxRunner(script, timeout_s=1).run(tmp_path, ["ls"])


def test_each_run_has_its_own_container_and_a_finished_one_is_not_removed(tmp_path, monkeypatch):
    log = fake_docker(tmp_path, monkeypatch, run="exit 0")
    runner = SandboxRunner(RUN_SH, timeout_s=10)

    runner.run(tmp_path, ["ls"])
    runner.run(tmp_path, ["ls"])

    calls = log.read_text().splitlines()
    assert [call.split()[0] for call in calls] == ["run", "run"]
    assert container_name(calls[0]) != container_name(calls[1])


def test_the_script_alone_names_no_container_and_keeps_every_isolation_flag(tmp_path, monkeypatch):
    log = fake_docker(tmp_path, monkeypatch, run="exit 0")
    monkeypatch.delenv("VERITRIAGE_SANDBOX_NAME", raising=False)

    subprocess.run([str(RUN_SH), str(tmp_path), "ls"], check=True, timeout=10)

    call = log.read_text()
    assert "--name" not in call
    for flag in (
        "--rm",
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--pids-limit 128",
        "--memory 512m",
        "--cpus 1",
        "target=/workspace,readonly",
    ):
        assert flag in call


def test_the_log_records_how_long_each_program_took_but_not_its_arguments(tmp_path, caplog):
    script = executable(tmp_path / "fake-run.sh", "exit 0")

    with caplog.at_level(logging.INFO, logger="veritriage.tools.sandbox"):
        SandboxRunner(script, timeout_s=10).run(tmp_path, ["semgrep", "private-path"])

    assert len(caplog.messages) == 1
    assert caplog.messages[0].startswith("semgrep: 0.")
    assert "private-path" not in caplog.text


@pytest.mark.sandbox
def test_a_real_container_is_gone_after_its_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr("veritriage.tools.sandbox.uuid4", lambda: "timeout-test")

    with pytest.raises(ToolError, match=r"timed out after 5 s$"):
        SandboxRunner(RUN_SH, timeout_s=5).run(tmp_path, ["sleep", "60"])

    listed = subprocess.run(
        ["docker", "ps", "--all", "--quiet", "--filter", "name=veritriage-timeout-test"],
        capture_output=True,
        check=True,
        timeout=30,
    )
    assert listed.stdout == b""
