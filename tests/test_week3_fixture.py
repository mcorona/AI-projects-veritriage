"""ADR-007: a frozen synthetic case, isolated from its labels and from other pairs."""

import importlib.util
import json
import types
from collections import Counter
from pathlib import Path

import pytest

from veritriage import fixture_tree

ROOT = Path(__file__).resolve().parents[1]
LABELS = ROOT / "evals" / "cases" / "week3-memory" / "expected.json"


@pytest.fixture(scope="module")
def script(pytestconfig):
    # Load the script from the active checkout, even if tests are symlinked into it.
    path = pytestconfig.rootpath / "scripts" / "week3_fixture.py"
    spec = importlib.util.spec_from_file_location("week3_fixture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def lab(script, tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    monkeypatch.setattr(script, "FIXTURES", fixtures)
    return script


def test_pair_roots_are_unique_but_match_the_frozen_case(lab):
    expected = json.loads(LABELS.read_text(encoding="utf-8"))
    with lab.fixture_pair() as first, lab.fixture_pair() as second:
        assert first != second
        for root in (first, second):
            assert root.resolve().parent == lab.FIXTURES
            assert not LABELS.resolve().is_relative_to(root)
            assert {p.name for p in root.iterdir()} == {
                "app.py",
                "clean.py",
                "config.py",
                "requirements.txt",
            }
            assert lab.verify_fixture(root) == expected["fixture_sha256"]
    assert not first.exists() and not second.exists()


def test_failure_cleans_up_the_generated_tree(lab):
    with pytest.raises(RuntimeError, match="aborted"):
        with lab.fixture_pair() as root:
            raise RuntimeError("aborted")
    assert not root.exists()


@pytest.mark.parametrize("change", ["edit", "delete", "extra", "symlink", "directory"])
def test_verify_again_before_the_second_run(lab, change, tmp_path):
    with lab.fixture_pair() as root:
        file = root / "clean.py"
        if change == "edit":
            file.write_bytes(b"changed")
        elif change == "extra":
            (root / "expected.json").write_text("[]")
        else:
            file.unlink()
            if change == "symlink":
                other = tmp_path / "copy.py"
                other.write_bytes(b"import sys\n\nvalue = int(sys.argv[1])\n")
                file.symlink_to(other)
            elif change == "directory":
                file.mkdir()
        with pytest.raises(ValueError, match="fixture"):
            lab.verify_fixture(root)


def test_a_member_that_grows_after_its_size_check_is_rejected(lab, tmp_path, monkeypatch):
    path = tmp_path / "member"
    path.write_bytes(b"abcd!")
    monkeypatch.setattr(
        fixture_tree.os, "fstat", lambda fd: types.SimpleNamespace(st_nlink=1, st_size=4)
    )
    with pytest.raises(ValueError, match="fixture"):
        fixture_tree.read_member(path, 4)


def test_same_size_edit_is_not_the_frozen_case(lab):
    with lab.fixture_pair() as root:
        (root / "requirements.txt").write_bytes(b"pyyaml==5.3.2\n")
        with pytest.raises(ValueError, match="digest"):
            lab.verify_fixture(root)


def test_reject_a_member_shared_by_two_pairs(lab):
    with lab.fixture_pair() as first, lab.fixture_pair() as second:
        path = first / "clean.py"
        path.unlink()
        path.hardlink_to(second / "clean.py")
        with pytest.raises(ValueError, match="fixture"):
            lab.verify_fixture(first)


@pytest.mark.parametrize("case", ["symlink", "missing"])
def test_refuse_a_bad_fixture_directory_before_generation(lab, tmp_path, monkeypatch, case):
    if case == "symlink":
        directory = tmp_path / "redirect"
        directory.symlink_to(tmp_path, target_is_directory=True)
    else:
        directory = tmp_path / "missing"
    monkeypatch.setattr(lab, "FIXTURES", directory)

    def forbidden(*args, **kwargs):
        raise AssertionError("tried to create a fixture outside the project")

    monkeypatch.setattr(fixture_tree.tempfile, "TemporaryDirectory", forbidden)
    with pytest.raises(ValueError, match="fixture"), lab.fixture_pair():
        pytest.fail("created a fixture outside the project")


def test_refuse_a_fixture_directory_below_a_symlink(lab, tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    (real / "fixtures").mkdir()
    redirect = tmp_path / "redirect"
    redirect.symlink_to(real, target_is_directory=True)
    monkeypatch.setattr(lab, "FIXTURES", redirect / "fixtures")
    with pytest.raises(ValueError, match="fixture"), lab.fixture_pair():
        pytest.fail("created a fixture below a symlink")


def test_identical_files_outside_the_fixture_tree_are_not_a_synthetic_target(lab, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    with lab.fixture_pair() as root:
        for file in root.iterdir():
            (outside / file.name).write_bytes(file.read_bytes())
        with pytest.raises(ValueError, match="fixture"):
            lab.verify_fixture(outside)
        alias = outside / "alias"
        alias.symlink_to(root, target_is_directory=True)
        with pytest.raises(ValueError, match="fixture"):
            lab.verify_fixture(alias)


@pytest.mark.sandbox
@pytest.mark.anyio
async def test_scanners_match_all_labels_and_leave_the_control_clean(script):
    from mcp import Client

    from veritriage.mcp.server import build_server
    from veritriage.tools.sandbox import SandboxRunner

    expected = json.loads(LABELS.read_text(encoding="utf-8"))
    tools = {"semgrep": "run_semgrep", "gitleaks": "run_gitleaks", "osv": "run_osv_scan"}
    runner = SandboxRunner(ROOT / "sandbox" / "run.sh")
    with script.fixture_pair() as root:
        async with Client(build_server(root, runner)) as client:
            for scanner, tool in tools.items():
                result = await client.call_tool(tool, {"path": "."})
                assert not result.is_error, tool
                report = json.loads(result.content[0].text)
                assert report["scanner"] == scanner
                assert report["notes"] == []
                assert report["total"] == report["returned"] == len(report["findings"])
                assert all(f["file"] not in expected["clean_files"] for f in report["findings"])
                actual = [_identity(scanner, f) for f in report["findings"]]
                labels = [f for f in expected["findings"] if f["scanner"] == scanner]
                assert _counts(actual) == _counts(labels)


def _counts(rows):
    return Counter(json.dumps(row, sort_keys=True) for row in rows)


def _identity(scanner, finding):
    if scanner == "osv":
        fields = {k: finding[k] for k in ("file", "package", "version", "ecosystem")}
        return {"scanner": scanner, **fields, "advisories": sorted(set(finding["advisories"]))}
    return {"scanner": scanner, **{k: finding[k] for k in ("file", "rule", "line")}}
