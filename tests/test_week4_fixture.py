"""ADR-008: each of the 50 benchmark cases comes from frozen definitions, isolated per run."""

import importlib.util
import json
import types
from pathlib import Path

import pytest

from veritriage import fixture_tree

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "evals" / "cases" / "week4-benchmark" / "cases"
CASE_IDS = [f"w4-{number:03d}" for number in range(1, 51)]


def expected(case_id):
    return json.loads((CASES / case_id / "expected.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def script(pytestconfig):
    # Load the script from the active checkout, even if tests are symlinked into it.
    path = pytestconfig.rootpath / "scripts" / "week4_fixture.py"
    spec = importlib.util.spec_from_file_location("week4_fixture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def lab(script, tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    monkeypatch.setattr(script, "FIXTURES", fixtures)
    return script


def test_the_benchmark_has_fifty_unique_cases(lab):
    ids = lab.case_ids()
    assert tuple(ids) == tuple(CASE_IDS)
    assert len(ids) == len(set(ids)) == 50


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_each_root_matches_the_frozen_digest(lab, case_id):
    labels = expected(case_id)
    with lab.fixture_root(case_id) as root:
        assert root.resolve().parent == lab.FIXTURES
        assert not (CASES / case_id).resolve().is_relative_to(root)
        assert {path.name for path in root.iterdir()} == set(lab.case_files(case_id))
        assert lab.verify_fixture(case_id, root) == labels["fixture_sha256"]
    assert not root.exists()


def test_failure_cleans_up_the_generated_tree(lab):
    with pytest.raises(RuntimeError, match="aborted"):
        with lab.fixture_root("w4-001") as root:
            raise RuntimeError("aborted")
    assert not root.exists()


def test_unknown_case_is_refused(lab):
    with pytest.raises(ValueError, match="fixture case"), lab.fixture_root("w4-999"):
        pytest.fail("opened an unknown case")
    with pytest.raises(ValueError, match="fixture case"):
        lab.verify_fixture("w4-999", lab.FIXTURES)


@pytest.mark.parametrize("change", ["edit", "delete", "extra", "symlink", "directory"])
def test_verify_again_before_the_second_run(lab, change, tmp_path):
    with lab.fixture_root("w4-036") as root:
        file = root / "app.py"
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
            lab.verify_fixture("w4-036", root)


def test_a_member_that_grows_after_its_size_check_is_rejected(tmp_path, monkeypatch):
    path = tmp_path / "member"
    path.write_bytes(b"abcd!")
    monkeypatch.setattr(
        fixture_tree.os, "fstat", lambda fd: types.SimpleNamespace(st_nlink=1, st_size=4)
    )
    with pytest.raises(ValueError, match="fixture"):
        fixture_tree.read_member(path, 4)


def test_same_size_edit_is_not_the_frozen_case(lab):
    with lab.fixture_root("w4-046") as root:
        (root / "requirements.txt").write_bytes(b"requests==2.33.1\n")
        with pytest.raises(ValueError, match="digest"):
            lab.verify_fixture("w4-046", root)


def test_reject_a_member_shared_by_two_roots(lab):
    with lab.fixture_root("w4-046") as first, lab.fixture_root("w4-046") as second:
        path = first / "requirements.txt"
        path.unlink()
        path.hardlink_to(second / "requirements.txt")
        with pytest.raises(ValueError, match="fixture"):
            lab.verify_fixture("w4-046", first)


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
    with pytest.raises(ValueError, match="fixture"), lab.fixture_root("w4-001"):
        pytest.fail("created a fixture outside the project")


def test_refuse_a_fixture_directory_below_a_symlink(lab, tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    (real / "fixtures").mkdir()
    redirect = tmp_path / "redirect"
    redirect.symlink_to(real, target_is_directory=True)
    monkeypatch.setattr(lab, "FIXTURES", redirect / "fixtures")
    with pytest.raises(ValueError, match="fixture"), lab.fixture_root("w4-001"):
        pytest.fail("created a fixture below a symlink")


def test_identical_files_outside_the_fixture_tree_are_not_a_synthetic_target(lab, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    with lab.fixture_root("w4-036") as root:
        for file in root.iterdir():
            (outside / file.name).write_bytes(file.read_bytes())
        with pytest.raises(ValueError, match="fixture"):
            lab.verify_fixture("w4-036", outside)
        alias = outside / "alias"
        alias.symlink_to(root, target_is_directory=True)
        with pytest.raises(ValueError, match="fixture"):
            lab.verify_fixture("w4-036", alias)
