"""The Claude Code edit hook: findings and tool errors both stop the work, and differ in text."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parents[1] / ".claude" / "hooks" / "semgrep-gate.sh"


def run_hook(tmp_path: Path, semgrep_exit: int, payload: dict) -> subprocess.CompletedProcess[str]:
    """Run the hook with a stand-in semgrep that prints its last argument and exits as told."""
    semgrep = tmp_path / "semgrep"
    semgrep.write_text(
        f'#!/bin/sh\nfor last; do :; done\necho "scanned [$last]"\nexit {semgrep_exit}\n'
    )
    semgrep.chmod(0o755)
    return subprocess.run(
        ["sh", str(HOOK)],
        input=json.dumps(payload),
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


@pytest.mark.parametrize(
    ("semgrep_exit", "hook_exit", "message"),
    [(0, 0, ""), (1, 2, "SEMGREP FINDINGS"), (2, 2, "SEMGREP TOOL ERROR")],
)
def test_the_hook_reports_what_semgrep_found(tmp_path, semgrep_exit, hook_exit, message):
    edited = tmp_path / "a $(touch pwned) file.py"  # a hostile name stays one argument
    edited.write_text("x = 1\n")

    done = run_hook(tmp_path, semgrep_exit, {"tool_input": {"file_path": str(edited)}})

    assert done.returncode == hook_exit
    assert done.stderr.startswith(message)
    assert (f"scanned [{edited}]" in done.stderr) is bool(message)


@pytest.mark.parametrize("payload", [{}, {"tool_input": {"file_path": "/no/such/file.py"}}])
def test_the_hook_ignores_a_call_without_a_file(tmp_path, payload):
    assert run_hook(tmp_path, 1, payload).returncode == 0
