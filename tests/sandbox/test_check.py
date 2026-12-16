"""The sandbox self-check's scanner checks: the container runs them; these tests pin the logic."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

# No resolve(): under the mutator's symlink overlay, resolve() would load the unmutated original.
_CHECK_PY = Path(__file__).parents[2] / "sandbox" / "check.py"
_spec = importlib.util.spec_from_file_location("sandbox_check", _CHECK_PY)
assert _spec is not None and _spec.loader is not None
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)


class _RunResult:
    def __init__(self, returncode: int):
        self.returncode = returncode


class _FakePath:
    """A stub for the two fixed paths scanner_data_present looks at."""

    def __init__(self, is_dir: bool, matches: list[object]):
        self._is_dir = is_dir
        self._matches = matches

    def is_dir(self) -> bool:
        return self._is_dir

    def rglob(self, pattern: str) -> list[object]:
        assert pattern in ("*.yaml", "*.zip")
        return self._matches


def test_all_three_scanners_answering_version_is_a_pass(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        assert kwargs["capture_output"] is True
        assert kwargs["timeout"] == 60
        # The check asks for return codes, not exceptions: a scanner that fails must
        # become a FAIL line, not a traceback.
        assert kwargs["check"] is False
        return _RunResult(0)

    monkeypatch.setattr(check.subprocess, "run", fake_run)

    assert check.scanners_installed() is True
    expected = [["semgrep", "--version"], ["gitleaks", "--version"], ["osv-scanner", "--version"]]
    assert calls == expected


def test_a_scanner_exiting_nonzero_fails_the_check(monkeypatch):
    monkeypatch.setattr(check.subprocess, "run", lambda argv, **kwargs: _RunResult(1))
    assert check.scanners_installed() is False


def test_a_missing_scanner_binary_fails_the_check(monkeypatch):
    def missing(argv, **kwargs):
        raise OSError("No such file or directory")

    monkeypatch.setattr(check.subprocess, "run", missing)
    assert check.scanners_installed() is False


def test_a_scanner_that_hangs_fails_the_check_instead_of_hanging(monkeypatch):
    def slow(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 60)

    monkeypatch.setattr(check.subprocess, "run", slow)
    assert check.scanners_installed() is False


def test_the_scanner_data_check_passes_when_rules_and_databases_are_present(monkeypatch):
    monkeypatch.setattr(
        check,
        "Path",
        lambda name: _FakePath(True, [object()]),
    )

    assert check.scanner_data_present() is True


@pytest.mark.parametrize(
    ("rules", "osv"),
    [
        # A directory with no rule files is not vendored data.
        (_FakePath(True, []), _FakePath(True, [object()])),
        # A cache directory with no database archives is not vendored data.
        (_FakePath(True, [object()]), _FakePath(True, [])),
        # Missing directories are not vendored data.
        (_FakePath(False, []), _FakePath(True, [object()])),
        (_FakePath(True, [object()]), _FakePath(False, [])),
    ],
)
def test_the_scanner_data_check_fails_when_data_is_missing(monkeypatch, rules, osv):
    monkeypatch.setattr(check, "Path", lambda name: rules if "rules" in name else osv)

    assert check.scanner_data_present() is False


def test_main_reports_a_pass_when_every_check_holds(monkeypatch, capsys):
    monkeypatch.setattr(check, "CHECKS", {"alpha": lambda: True, "beta": lambda: True})

    assert check.main() == 0
    out = capsys.readouterr().out
    assert "PASS  alpha" in out
    assert "PASS  beta" in out
    assert "2/2 sandbox properties hold" in out


def test_main_reports_the_failing_check_and_exits_1(monkeypatch, capsys):
    monkeypatch.setattr(check, "CHECKS", {"alpha": lambda: True, "beta": lambda: False})

    assert check.main() == 1
    out = capsys.readouterr().out
    assert "PASS  alpha" in out
    assert "FAIL  beta" in out
    assert "1/2 sandbox properties hold" in out


def test_main_treats_a_crashing_check_as_a_failure(monkeypatch, capsys):
    def crash():
        raise RuntimeError("boom")

    monkeypatch.setattr(check, "CHECKS", {"alpha": crash})

    assert check.main() == 1
    out = capsys.readouterr().out
    assert "FAIL  alpha (RuntimeError)" in out
