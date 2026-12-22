"""Shared answer parsing for the graders: canonical identities and strict JSON arrays."""

import json

import pytest

from veritriage.agent.memory import finding_key
from veritriage.grading import item_key, parse_answer

SEMGREP = {"scanner": "semgrep", "file": "app.py", "rule": "r1", "line": 3}
GITLEAKS = {"scanner": "gitleaks", "file": "config.py", "rule": "github-pat", "line": 1}
OSV = {
    "scanner": "osv",
    "file": "requirements.txt",
    "package": "pyyaml",
    "version": "5.3.1",
    "ecosystem": "PyPI",
    "advisories": ["PYSEC-2021-142", "GHSA-8q59-q68h-6hv4"],
}


def test_item_key_canonicalizes_path_and_line_before_hashing():
    assert item_key({**SEMGREP, "file": "./app.py", "line": "0000000003"}) == finding_key(
        "semgrep", SEMGREP
    )
    assert item_key({**GITLEAKS, "file": "config.py/", "line": "0001"}) == finding_key(
        "gitleaks", GITLEAKS
    )
    assert item_key({**OSV, "file": "./requirements.txt"}) == finding_key("osv", OSV)


def test_item_key_returns_none_for_anything_that_is_not_a_valid_identity():
    invalid = [
        "app.py:3",
        3,
        [SEMGREP],
        {**SEMGREP, "scanner": "trivy"},
        {**SEMGREP, "line": 0},
        {**SEMGREP, "file": "../app.py"},
    ]
    assert [item_key(item) for item in invalid] == [None] * len(invalid)


def test_parse_answer_keeps_invalid_items_in_place():
    items = [SEMGREP, "bad", {**GITLEAKS, "file": "./config.py", "line": "1"}]

    assert parse_answer(json.dumps(items)) == (
        finding_key("semgrep", SEMGREP),
        None,
        finding_key("gitleaks", GITLEAKS),
    )


def test_parse_answer_accepts_only_one_json_array():
    assert parse_answer("{}") is None
    assert parse_answer("not json") is None
    assert parse_answer("[] []") is None


@pytest.mark.parametrize("answer", ["[NaN]", "[Infinity]", "[-Infinity]", '[{"line": NaN}]'])
def test_parse_answer_rejects_constants_that_are_not_json(answer):
    assert parse_answer(answer) is None


@pytest.mark.parametrize("answer", [None, 42, b"[]", []])
def test_parse_answer_rejects_an_answer_that_is_not_text(answer):
    assert parse_answer(answer) is None


def test_lone_surrogates_are_invalid_items_not_crashes():
    assert item_key({**SEMGREP, "file": "a\ud800.py"}) is None
    assert item_key({**SEMGREP, "rule": "r\ud800"}) is None
    assert item_key({**OSV, "package": "p\ud800"}) is None
    assert parse_answer(json.dumps([{**SEMGREP, "file": "\ud800"}])) == (None,)
