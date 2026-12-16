"""The sandbox self-check's scanner checks: the container runs them; these tests pin the logic."""

from __future__ import annotations

import json
import subprocess

import pytest


class _RunResult:
    def __init__(self, returncode: int):
        self.returncode = returncode


def test_all_three_scanners_answering_version_is_a_pass(check, monkeypatch):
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


def test_a_scanner_exiting_nonzero_fails_the_check(check, monkeypatch):
    monkeypatch.setattr(check.subprocess, "run", lambda argv, **kwargs: _RunResult(1))
    assert check.scanners_installed() is False


def test_a_missing_scanner_binary_fails_the_check(check, monkeypatch):
    def missing(argv, **kwargs):
        raise OSError("No such file or directory")

    monkeypatch.setattr(check.subprocess, "run", missing)
    assert check.scanners_installed() is False


def test_a_scanner_that_hangs_fails_the_check_instead_of_hanging(check, monkeypatch):
    def slow(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 60)

    monkeypatch.setattr(check.subprocess, "run", slow)
    assert check.scanners_installed() is False


@pytest.fixture
def vendored(tmp_path):
    """A complete vendored-data layout: a merged rules file and one OSV database archive."""
    rules = tmp_path / "semgrep-rules.json"
    rules.write_text(json.dumps({"rules": [{"id": "r1"}]}), encoding="utf-8")
    osv = tmp_path / "cache" / "osv-scalibr"
    (osv / "PyPI").mkdir(parents=True)
    (osv / "PyPI" / "all.zip").write_bytes(b"PK")
    return rules, osv


def test_the_scanner_data_check_passes_when_rules_and_databases_are_present(check, vendored):
    assert check.scanner_data_present(*vendored) is True


@pytest.mark.parametrize(
    "rules_text",
    [
        None,  # the merged rules file is missing
        "not json",
        json.dumps({"rules": []}),  # a rules file with no rules is not vendored data
        json.dumps({"other": [1]}),
        json.dumps(["r1"]),
        json.dumps({"rules": "r1"}),
    ],
)
def test_the_scanner_data_check_fails_without_a_usable_rules_file(check, vendored, rules_text):
    rules, osv = vendored
    if rules_text is None:
        rules.unlink()
    else:
        rules.write_text(rules_text, encoding="utf-8")

    assert check.scanner_data_present(rules, osv) is False


def test_the_scanner_data_check_fails_without_an_osv_database(check, vendored):
    rules, osv = vendored
    (osv / "PyPI" / "all.zip").unlink()
    assert check.scanner_data_present(rules, osv) is False  # a cache with no archives

    assert check.scanner_data_present(rules, osv / "missing") is False  # no cache at all


def test_main_reports_a_pass_when_every_check_holds(check, monkeypatch, capsys):
    monkeypatch.setattr(check, "CHECKS", {"alpha": lambda: True, "beta": lambda: True})

    assert check.main() == 0
    out = capsys.readouterr().out
    assert "PASS  alpha" in out
    assert "PASS  beta" in out
    assert "2/2 sandbox properties hold" in out


def test_main_reports_the_failing_check_and_exits_1(check, monkeypatch, capsys):
    monkeypatch.setattr(check, "CHECKS", {"alpha": lambda: True, "beta": lambda: False})

    assert check.main() == 1
    out = capsys.readouterr().out
    assert "PASS  alpha" in out
    assert "FAIL  beta" in out
    assert "1/2 sandbox properties hold" in out


def test_main_treats_a_crashing_check_as_a_failure(check, monkeypatch, capsys):
    def crash():
        raise RuntimeError("boom")

    monkeypatch.setattr(check, "CHECKS", {"alpha": crash})

    assert check.main() == 1
    out = capsys.readouterr().out
    assert "FAIL  alpha (RuntimeError)" in out
