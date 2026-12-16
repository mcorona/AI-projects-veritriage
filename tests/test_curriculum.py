import copy
import datetime as dt
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("curriculum", ROOT / "scripts" / "curriculum.py")
curriculum = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(curriculum)


@pytest.fixture(scope="module")
def data():
    return curriculum.load()


def test_generated_files_match_the_yaml(data):
    """The README, the program and the radar are generated: none may drift from the source."""
    for path, text in curriculum.expected_files(data).items():
        assert path.read_text(encoding="utf-8") == text, f"run `make curriculum`: {path.name}"


def test_phases_cover_every_week_once(data):
    weeks = [w for p in data["phases"] for w in range(p["weeks"][0], p["weeks"][1] + 1)]
    assert weeks == list(range(1, data["program"]["pace"]["weeks"] + 1))


def test_hours_add_up_for_every_pace(data):
    pace = data["program"]["pace"]
    total = pace["hours_per_week"] * pace["weeks"]
    for alt in data["program"]["alternative_paces"]:
        assert abs(alt["hours_per_week"] * alt["weeks"] - total) <= 0.1 * total, alt["name"]


def test_stale_lists_only_overdue_tools(data):
    assert curriculum.stale_tools(data, data["program"]["released"]) == []
    later = max(t["review_by"] for t in data["tools"]) + dt.timedelta(days=1)
    assert len(curriculum.stale_tools(data, later)) == len(data["tools"])


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["tools"][0].update(ring="maybe"), "ring must be one of"),
        (lambda d: d["tools"][0].update(source="http://example.com"), "https source"),
        (lambda d: d["tools"][0].update(review_by=dt.date(2000, 1, 1)), "before last_reviewed"),
        (lambda d: d["tools"].append(copy.deepcopy(d["tools"][0])), "duplicated"),
        (lambda d: d["phases"][0].update(weeks=[1, 2]), "cover weeks"),
        # Phase 1, not Phase 0: the shipped Phase 0 is already done with evidence, so moving it to
        # done would be a no-op and nothing would raise.
        (lambda d: d["phases"][1].update(status="done"), "evidence"),
        (lambda d: d["phases"][0].update(exit_test=""), "exit test"),
        (lambda d: d["phases"][0]["labs"][0].update(week=7), "outside the phase"),
    ],
)
def test_validation_rejects_broken_entries(data, mutate, message):
    broken = copy.deepcopy(data)
    mutate(broken)
    with pytest.raises(curriculum.CurriculumError, match=message):
        curriculum.validate(broken)
