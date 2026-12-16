"""The build-time rule merge: one JSON file loads in seconds where 688 YAML files took minutes.

The first real build proved why a clash must fail: tainted-sql-string exists in several
directories, and a merge without namespacing silently dropped rules.
"""

from __future__ import annotations

import json

import pytest
import yaml


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def rules_tree(tmp_path):
    root = tmp_path / "semgrep-rules"
    _write(root / "python" / "a.yaml", "rules:\n  - id: rule-a\n    message: a\n")
    _write(root / "generic" / "b.yml", "rules:\n  - id: rule-b\n    message: b\n")
    # Test targets and their expectations sit next to the rules; they are not rules.
    _write(root / "python" / "a.test.yaml", "rules:\n  - id: not-a-rule\n")
    _write(root / "generic" / "b.test.yml", "rules:\n  - id: not-a-rule-either\n")
    _write(root / "python" / "a.py", "import os\n")
    # A YAML file that is not a rule file is skipped, not an error.
    _write(root / "yaml" / "notes.yaml", "title: not rules\n")
    return root


def test_collect_finds_rule_files_and_skips_test_files(merge_rules, rules_tree):
    found = [p.relative_to(rules_tree).as_posix() for p in merge_rules.collect(rules_tree)]

    assert found == ["generic/b.yml", "python/a.yaml", "yaml/notes.yaml"]


def test_merge_namespaces_every_rule_id_by_its_directory(merge_rules, rules_tree):
    merged = merge_rules.merge(merge_rules.sources(rules_tree), yaml.safe_load)

    assert [rule["id"] for rule in merged] == ["generic.rule-b", "python.rule-a"]


def test_the_same_id_in_two_directories_keeps_both_rules(merge_rules):
    # The real rule set has this: tainted-sql-string lives in several framework directories.
    same = "rules:\n  - id: same\n"
    sources = [("python.django", same), ("python.flask", same)]

    merged = merge_rules.merge(sources, yaml.safe_load)

    assert [rule["id"] for rule in merged] == ["python.django.same", "python.flask.same"]


def test_a_duplicate_rule_id_in_one_directory_fails_the_merge(merge_rules):
    sources = [("python", "rules:\n  - id: same\n"), ("python", "rules:\n  - id: same\n")]

    with pytest.raises(ValueError, match="duplicate rule id: python.same"):
        merge_rules.merge(sources, yaml.safe_load)


def test_a_rule_without_an_id_fails_the_merge(merge_rules):
    with pytest.raises(ValueError, match="rule without an id"):
        merge_rules.merge([("python", "rules:\n  - message: anonymous\n")], yaml.safe_load)


def test_main_writes_the_merged_rules_as_json(merge_rules, rules_tree, tmp_path, capsys):
    out = tmp_path / "semgrep-rules.json"

    assert merge_rules.main([str(rules_tree), str(out)], load=yaml.safe_load) == 0

    assert json.loads(out.read_text(encoding="utf-8")) == {
        "rules": [
            {"id": "generic.rule-b", "message": "b"},
            {"id": "python.rule-a", "message": "a"},
        ]
    }
    assert "merged 2 rules from 3 files" in capsys.readouterr().out


def test_main_fails_when_no_rule_is_found(merge_rules, tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "semgrep-rules.json"

    assert merge_rules.main([str(empty), str(out)], load=yaml.safe_load) == 1
    assert not out.exists()  # no half-built rules file for the image to ship
    assert "no rules found" in capsys.readouterr().err


def test_main_refuses_the_wrong_number_of_arguments(merge_rules, capsys):
    assert merge_rules.main(["only-one"], load=yaml.safe_load) == 2
    assert "usage" in capsys.readouterr().err
