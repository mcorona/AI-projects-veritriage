"""ADR-007, Decision 6: deterministic hits, their evidence, and token totals for one run."""

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from veritriage.agent.memory import finding_key
from veritriage.trace import TraceEvent

ROOT = Path(__file__).resolve().parents[2]
LABELS = json.loads(
    (ROOT / "evals" / "cases" / "week3-memory" / "expected.json").read_text(encoding="utf-8")
)
FINDINGS = LABELS["findings"]
SEMGREP_EVAL, SEMGREP_GENERIC, SEMGREP_PAT, GITLEAKS_PAT, OSV_PYYAML = FINDINGS


@pytest.fixture(scope="module")
def grader(pytestconfig):
    # Load the grader from the active checkout; `evals/` is not a Python package.
    path = pytestconfig.rootpath / "evals" / "graders" / "memory_hits.py"
    spec = importlib.util.spec_from_file_location("memory_hits", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop(spec.name, None)


def key(label: dict[str, Any]) -> str:
    """The canonical key of one frozen label."""
    return finding_key(label["scanner"], label)


def event(kind: str, step: int = 0, **payload: Any) -> TraceEvent:
    return TraceEvent(run_id="run-a", step=step, kind=kind, agent="agent", payload=payload)


def result(name: Any, evidence: Any, ok: Any = True) -> TraceEvent:
    return event("tool_result", id="c1", name=name, ok=ok, output="{}", evidence=evidence)


def grade(grader, answer: str, events: list[TraceEvent]):
    return grader.grade_run(answer, events, grader.label_keys(LABELS))


# --- Labels ---------------------------------------------------------------------------------------


def test_the_frozen_labels_give_five_distinct_keys(grader):
    keys = grader.label_keys(LABELS)

    assert keys == tuple(key(label) for label in FINDINGS)
    assert len(set(keys)) == 5
    assert all(isinstance(k, str) and len(k) == 64 for k in keys)


@pytest.mark.parametrize(
    "findings",
    [
        [{**SEMGREP_EVAL, "line": 0}],
        [{**SEMGREP_EVAL, "line": "3"}],
        [{**SEMGREP_EVAL, "scanner": "trivy"}],
        [{k: v for k, v in SEMGREP_EVAL.items() if k != "scanner"}],
        [{**SEMGREP_EVAL, "scanner": ["semgrep"]}],
        ["app.py:3"],
        [SEMGREP_EVAL, GITLEAKS_PAT, dict(SEMGREP_EVAL)],
    ],
    ids=[
        "bad-line",
        "string-line",
        "unknown-scanner",
        "no-scanner",
        "scanner-type",
        "not-an-object",
        "duplicate",
    ],
)
def test_an_invalid_duplicate_or_non_canonical_label_is_rejected(grader, findings):
    with pytest.raises(ValueError, match="label"):
        grader.label_keys({**LABELS, "findings": findings})


@pytest.mark.parametrize("document", [{}, {"findings": "app.py"}, {"findings": {"a": 1}}])
def test_labels_must_be_a_list_of_findings(grader, document):
    with pytest.raises(ValueError, match="labels"):
        grader.label_keys(document)


# --- Parsing the answer ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        "",
        "The findings are: []",
        "```json\n[]\n```",
        '{"findings": []}',
        '[{"scanner": "semgrep",]',
        "[] []",
        "null",
        "[" * 100_000 + "]" * 100_000,
    ],
    ids=["empty", "prose", "code-fence", "object", "invalid", "two-arrays", "null", "deep"],
)
def test_an_answer_that_is_not_one_json_array_is_not_graded(grader, answer):
    assert grader.parse_answer(answer) is None
    assert grade(grader, answer, [result("run_semgrep", [key(SEMGREP_EVAL)])]) == grader.Grade(
        answer_valid=False,
        expected=5,
        hits=0,
        verified=0,
        memory_only=0,
        unsupported=0,
        false_positives=0,
    )


def test_identity_fields_are_canonicalized_before_matching(grader):
    shuffled = ["PYSEC-2021-142", "GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"]
    items = [
        {**SEMGREP_EVAL, "file": "./app.py", "line": "0000000003", "severity": "ERROR"},
        {**GITLEAKS_PAT, "file": "config.py/", "line": "0001"},
        {**OSV_PYYAML, "advisories": shuffled, "summary": "extra fields are ignored"},
    ]
    # Surrounding whitespace is ignored, even characters that JSON itself does not accept.
    answer = "\x0c\n" + json.dumps(items) + " \x0c"

    assert grader.parse_answer(answer) == (key(SEMGREP_EVAL), key(GITLEAKS_PAT), key(OSV_PYYAML))


INVALID_ITEMS: list[Any] = [
    {**SEMGREP_EVAL, "line": True},
    {**SEMGREP_EVAL, "line": 3.0},
    {**SEMGREP_EVAL, "line": "3.0"},
    {**SEMGREP_EVAL, "line": "-3"},
    {**SEMGREP_EVAL, "line": ""},
    {**SEMGREP_EVAL, "line": "\u0663"},  # ARABIC-INDIC DIGIT THREE is not an ASCII digit
    {**SEMGREP_EVAL, "line": "12345678901"},
    {**SEMGREP_EVAL, "line": "00000000003"},
    {**SEMGREP_EVAL, "file": "../app.py"},
    {**SEMGREP_EVAL, "file": "a/../app.py"},
    {**SEMGREP_EVAL, "file": "/app.py"},
    {**SEMGREP_EVAL, "file": ""},
    {**SEMGREP_EVAL, "file": 3},
    {**SEMGREP_EVAL, "scanner": "trivy"},
    {**SEMGREP_EVAL, "scanner": "Semgrep"},
    {**SEMGREP_EVAL, "scanner": None},
    {**SEMGREP_EVAL, "scanner": ["semgrep"]},
    {k: v for k, v in SEMGREP_EVAL.items() if k != "scanner"},
    {**OSV_PYYAML, "advisories": "GHSA-8q59-q68h-6hv4"},
    "app.py:3",
    3,
    [SEMGREP_EVAL],
]


def test_invalid_items_stay_in_place_as_unmatched_entries(grader):
    assert grader.parse_answer(json.dumps(INVALID_ITEMS)) == (None,) * len(INVALID_ITEMS)


# --- Hits and false positives ---------------------------------------------------------------------


def test_each_label_matches_once_and_everything_else_is_a_false_positive(grader):
    extra = {**SEMGREP_EVAL, "line": 4}
    answer = json.dumps(
        [SEMGREP_EVAL, SEMGREP_EVAL, extra, {**SEMGREP_EVAL, "line": True}, GITLEAKS_PAT]
    )
    # A scanner showing the extra item does not make it a label.
    events = [result("run_semgrep", [key(SEMGREP_EVAL), finding_key("semgrep", extra)])]

    assert grade(grader, answer, events) == grader.Grade(
        answer_valid=True,
        expected=5,
        hits=2,
        verified=1,
        memory_only=0,
        unsupported=1,
        false_positives=3,
    )


def test_hits_take_the_first_matching_source(grader):
    answer = json.dumps([SEMGREP_EVAL, SEMGREP_PAT, GITLEAKS_PAT, OSV_PYYAML, SEMGREP_GENERIC])
    events = [
        result("run_semgrep", [key(SEMGREP_EVAL)]),
        result("recall_findings", [key(SEMGREP_EVAL), key(SEMGREP_PAT)]),
        result("run_gitleaks", [key(GITLEAKS_PAT)], ok=False),
        result("read_finding", [key(OSV_PYYAML)]),
        event("tool_call", id="c9", name="run_osv_scan", evidence=[key(SEMGREP_GENERIC)]),
    ]

    assert grade(grader, answer, events) == grader.Grade(
        answer_valid=True,
        expected=5,
        hits=5,
        verified=1,
        memory_only=1,
        unsupported=3,
        false_positives=0,
    )


def test_an_empty_array_is_a_valid_answer_with_no_hits(grader):
    events = [result("run_semgrep", [key(SEMGREP_EVAL)])]

    assert grade(grader, " [] ", events) == grader.Grade(
        answer_valid=True,
        expected=5,
        hits=0,
        verified=0,
        memory_only=0,
        unsupported=0,
        false_positives=0,
    )
    labels = (key(SEMGREP_EVAL), key(OSV_PYYAML))
    assert grader.grade_run(json.dumps([OSV_PYYAML]), [], labels) == grader.Grade(
        answer_valid=True,
        expected=2,
        hits=1,
        verified=0,
        memory_only=0,
        unsupported=1,
        false_positives=0,
    )


# --- Evidence and tokens from the trace -----------------------------------------------------------


def test_evidence_reads_only_successful_scan_and_recall_results(grader):
    k = [key(label) for label in FINDINGS]
    events = [
        event("run_start"),
        result("run_gitleaks", [k[0]]),
        result("run_gitleaks", [k[4]], ok=1),
        result("run_semgrep", [k[1]]),
        result("run_osv_scan", [k[2]]),
        result("recall_findings", [k[3]]),
        result("recall_findings", [k[4]], ok="true"),
        result("run_semgrep", "abcd"),
        result("run_semgrep", [k[4], 7]),
        result(["run_semgrep"], [k[4]]),
        result("get_scan_capabilities", [k[4]]),
        event("tool_call", name="run_semgrep", ok=True, evidence=[k[4]]),
        event("tool_result", id="c2", name="run_semgrep", ok=True, output="{}"),
        event("decision", outcome="finished", steps=1, tokens=0),
    ]

    assert grader.evidence(events) == (frozenset(k[:3]), frozenset({k[3]}))


def test_tokens_add_up_and_a_run_without_a_decision_is_excluded(grader):
    calls = [event("model_call", step=1, tokens=30), event("model_call", step=2, tokens=12)]
    decision = event("decision", step=3, outcome="finished", steps=2, tokens=42)

    assert grader.run_tokens([event("run_start"), *calls, decision]) == 42
    assert grader.run_tokens(calls) is None
    with pytest.raises(ValueError, match="tokens"):
        grader.run_tokens([*calls, event("decision", outcome="finished", steps=2, tokens=41)])
    with pytest.raises(ValueError, match="decision"):
        grader.run_tokens([*calls, decision, decision])
    one_call = [event("model_call", step=1, tokens=1)]
    mixed = [event("model_call", step=1, tokens=42), event("model_call", step=2, tokens="0")]
    for bad_calls, bad_total in [
        (one_call, True),
        (calls, 42.0),
        (mixed, 42),
    ]:
        bad_decision = event("decision", outcome="finished", steps=2, tokens=bad_total)
        with pytest.raises(ValueError, match="integers"):
            grader.run_tokens([*bad_calls, bad_decision])
