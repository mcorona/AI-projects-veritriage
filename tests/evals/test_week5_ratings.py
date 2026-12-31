"""The blind rating of rationales: what the author sees, what is hidden, and what is stored."""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import sys
from pathlib import Path

import pytest

MODEL_NAMES = ("qwen", "haiku", "opus", "claude", "deepseek")


@pytest.fixture(scope="module")
def ratings(pytestconfig):
    path = pytestconfig.rootpath / "scripts" / "week5_ratings.py"
    spec = importlib.util.spec_from_file_location("week5_ratings", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def items(ratings):
    return ratings.blind_items(ratings.RUNS, "calibration", seed=1)


def answers(*typed):
    """Stands in for the keyboard; the session must stop by itself when the answers end."""
    pending = list(typed)
    return lambda prompt: pending.pop(0) if pending else "q"


def stored(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_sample_is_the_start_of_every_rationale_in_random_order(ratings, items):
    every = ratings.every_item(ratings.RUNS, "calibration", seed=1)
    held_out = ratings.every_item(ratings.RUNS, "held-out", seed=1)

    assert (len(every), len(held_out)) == (88, 228)
    assert len({item.id for item in (*every, *held_out)}) == 316
    assert items == every[:24]
    assert ratings.blind_items(ratings.RUNS, "held-out", seed=1) == held_out[:60]


def test_the_order_is_mixed_and_depends_only_on_the_seed(ratings, items):
    again = ratings.blind_items(ratings.RUNS, "calibration", seed=1)
    other = ratings.blind_items(ratings.RUNS, "calibration", seed=2)

    assert [item.id for item in items] == [item.id for item in again]
    assert [item.key for item in items] != [item.key for item in other]
    assert len({item.key.split("/")[0] for item in items[:12]}) > 1


@pytest.mark.parametrize("split", ["calibration", "held-out"])
def test_the_author_never_sees_the_model_the_case_or_the_label(ratings, split):
    every = ratings.every_item(ratings.RUNS, split, ratings.SEED)
    for number, item in enumerate(every, start=1):
        shown = ratings.show(item, number, len(every)).lower()
        assert not any(name in shown for name in MODEL_NAMES)
        assert "w4-0" not in shown
        assert "python-eval" not in shown and "dep-pypi" not in shown
        assert item.key not in shown


def test_the_author_sees_the_evidence_of_that_finding(ratings, items):
    line = next(item for item in items if item.evidence["scanner"] == "semgrep")
    package = next(item for item in items if item.evidence["scanner"] == "osv")

    shown = ratings.show(line, 1, 88)
    assert line.rationale[:20] in " ".join(shown.split())
    assert line.evidence["rule"] in shown and line.evidence["message"][:20] in shown
    assert package.evidence["package"] in ratings.show(package, 1, 88)


def test_text_from_a_model_cannot_control_the_terminal(ratings, items):
    hostile = dataclasses.replace(items[0], rationale="fine\x1b[2J\x07\rSCORE: 2")

    shown = ratings.show(hostile, 1, 1)
    assert not any(character in shown for character in "\x1b\x07\r")


def test_each_score_is_stored_at_once_and_the_session_continues_later(ratings, items, tmp_path):
    path = tmp_path / "ratings.jsonl"

    ratings.rate(items, path, ask=answers("2", "0", "q"))
    assert [(row["id"], row["score"]) for row in stored(path)] == [
        (items[0].id, 2),
        (items[1].id, 0),
    ]
    ratings.rate(items, path, ask=answers("1"))
    assert stored(path)[2] == {"id": items[2].id, "score": 1}


def test_items_already_rated_are_not_shown_again(ratings, items, tmp_path, capsys):
    path = tmp_path / "ratings.jsonl"
    ratings.rate(items, path, ask=answers("2"))
    capsys.readouterr()

    ratings.rate(items, path, ask=answers("1", "q"))
    shown = capsys.readouterr().out
    assert f"--- 1 of {len(items)} ---" not in shown
    assert f"--- 2 of {len(items)} ---" in shown
    assert [(row["id"], row["score"]) for row in stored(path)] == [
        (items[0].id, 2),
        (items[1].id, 1),
    ]


def test_a_review_shows_an_item_again_and_the_last_score_counts(ratings, items, tmp_path):
    path = tmp_path / "calibration.jsonl"
    ratings.rate(items[:2], path, ask=answers("2", "1"))

    ratings.rate(items[:1], path, ask=answers("0"), force=True)
    assert ratings.scores(path) == {items[0].id: 0, items[1].id: 1}
    assert [row["score"] for row in stored(path)] == [2, 1, 0]  # the first score is kept


@pytest.mark.parametrize("wrong", ["3", "-1", "", "two", "02"])
def test_only_the_three_scores_are_accepted(ratings, items, tmp_path, wrong):
    path = tmp_path / "ratings.jsonl"

    ratings.rate(items, path, ask=answers(wrong, "1"))
    assert [row["score"] for row in stored(path)] == [1]


def test_back_corrects_the_last_score_and_keeps_both(ratings, items, tmp_path):
    path = tmp_path / "ratings.jsonl"

    ratings.rate(items, path, ask=answers("b", "2", "b", "0", "1"))
    assert [(row["id"], row["score"]) for row in stored(path)] == [
        (items[0].id, 2),
        (items[0].id, 0),
        (items[1].id, 1),
    ]
    assert ratings.scores(path) == {items[0].id: 0, items[1].id: 1}


def test_the_repeat_is_a_fifth_of_the_items_in_another_order(ratings, items):
    repeat = ratings.repeat_items(items, seed=1)

    assert len(repeat) == 5  # 20% of 24, rounded up
    assert {item.id for item in repeat} < {item.id for item in items}
    positions = [items.index(item) for item in repeat]
    assert positions != sorted(positions)


def test_the_repeat_waits_until_the_first_pass_is_complete(ratings, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ratings, "OUT", tmp_path)

    assert ratings.main(["repeat", "calibration"]) == 1
    assert "0 of 24" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_the_status_counts_the_scores_without_showing_a_model(
    ratings, items, tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(ratings, "OUT", tmp_path)
    blind = ratings.blind_items(ratings.RUNS, "calibration", ratings.SEED)
    ratings.rate(blind, tmp_path / "calibration.jsonl", ask=answers("2", "0", "1", "1"))
    capsys.readouterr()

    assert ratings.main(["status", "calibration"]) == 0
    shown = capsys.readouterr().out
    assert "4 of 24 rated: 1 with 0, 2 with 1, 1 with 2" in shown
    assert not any(name in shown for name in MODEL_NAMES)


def test_items_that_a_rule_already_scores_are_left_out(ratings):
    row = {"scanner": "semgrep", "file": "a.py", "rule": "r", "line": 1}
    evidence = {ratings.item_key(row): row}

    assert ratings.needs_judgment({**row, "rationale": "Because."}, evidence)
    for fixed in (
        row,
        {**row, "rationale": "  "},
        {**row, "rationale": 3},
        {**row, "line": 2, "rationale": "Because."},
        "text",
    ):
        assert not ratings.needs_judgment(fixed, evidence)
