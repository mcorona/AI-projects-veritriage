"""ADR-008 Decisions 1-3: deterministic grading of the Week 4 benchmark and profile selection."""

import importlib.util
import json
import sys
from fractions import Fraction
from pathlib import Path

import pytest

from veritriage.agent.memory import finding_key, scan_keys
from veritriage.trace import TraceEvent

ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = ROOT / "evals" / "cases" / "week4-benchmark"
MANIFEST = json.loads((BENCHMARK / "manifest.json").read_text(encoding="utf-8"))
TOOL_SCANNERS = {"run_semgrep": "semgrep", "run_gitleaks": "gitleaks", "run_osv_scan": "osv"}
ALL_TOOLS = ("run_gitleaks", "run_semgrep", "run_osv_scan")

S1 = {"scanner": "semgrep", "file": "app.py", "rule": "eval-detected", "line": 3}
S2 = {"scanner": "semgrep", "file": "app.py", "rule": "subprocess-shell-true", "line": 4}
G1 = {"scanner": "gitleaks", "file": "config.py", "rule": "github-pat", "line": 1}
GS = {"scanner": "semgrep", "file": "config.py", "rule": "generic-api-key", "line": 1}
O1 = {
    "scanner": "osv",
    "file": "requirements.txt",
    "package": "pyyaml",
    "version": "5.3.1",
    "ecosystem": "PyPI",
    "advisories": ["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"],
}


def key(identity):
    return finding_key(identity["scanner"], identity)


def frozen_labels():
    labels = {}
    for number in range(1, 51):
        case_id = f"w4-{number:03d}"
        path = BENCHMARK / "cases" / case_id / "expected.json"
        labels[case_id] = json.loads(path.read_text(encoding="utf-8"))
    return labels


LABELS = frozen_labels()


@pytest.fixture(scope="module")
def grader(pytestconfig):
    # Load the grader from the active checkout; `evals/` is not a Python package.
    path = pytestconfig.rootpath / "evals" / "graders" / "benchmark.py"
    spec = importlib.util.spec_from_file_location("benchmark_grader", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop(spec.name, None)


# --- Trace, label, and expected-result builders -------------------------------------------


def event(kind, **payload):
    return TraceEvent(run_id="run-a", step=0, kind=kind, agent="agent", payload=payload)


def finished():
    return event("decision", outcome="finished", steps=1, tokens=0)


def call_event(call_id, name, arguments):
    if not isinstance(arguments, str):
        arguments = json.dumps(arguments)
    return event("tool_call", id=call_id, name=name, arguments=arguments)


def result_event(call_id, name, output, ok=True, evidence=None):
    if not isinstance(output, str):
        output = json.dumps(output)
    payload = {"id": call_id, "name": name, "ok": ok, "output": output}
    if evidence is not None:
        payload["evidence"] = list(evidence)
    return event("tool_result", **payload)


def envelope(tool, findings, path=".", **overrides):
    report = {
        "scanner": TOOL_SCANNERS[tool],
        "path": path,
        "total": len(findings),
        "returned": len(findings),
        "findings": list(findings),
        "notes": [],
    }
    report.update(overrides)
    return report


def scan(call_id, tool, findings, path=".", *, evidence=None, **overrides):
    report = envelope(tool, findings, path=path, **overrides)
    keys = list(scan_keys(tool, report)) if evidence is None else evidence
    return [
        call_event(call_id, tool, {"path": path}),
        result_event(call_id, tool, report, evidence=keys),
    ]


def run(grader, case_id, answer, events, offered_tools=ALL_TOOLS):
    if not isinstance(answer, str):
        answer = json.dumps(answer)
    numbered = tuple(
        TraceEvent(
            run_id=item.run_id, step=step, kind=item.kind, agent=item.agent, payload=item.payload
        )
        for step, item in enumerate(events)
    )
    return grader.CaseRun(
        case_id=case_id, answer=answer, events=numbered, offered_tools=tuple(offered_tools)
    )


def vuln(vulnerability_id, *identities):
    return {"vulnerability_id": vulnerability_id, "accepted_findings": list(identities)}


def positive_label(case_id, vulnerabilities, required=(("run_semgrep", "."),)):
    return {
        "case_id": case_id,
        "kind": "positive",
        "required_scans": [{"tool": tool, "path": path} for tool, path in required],
        "vulnerabilities": list(vulnerabilities),
    }


def clean_label(case_id, required=(("run_semgrep", "."),)):
    return {**positive_label(case_id, [], required=required), "kind": "clean"}


def accepted(label):
    return [
        identity
        for vulnerability in label["vulnerabilities"]
        for identity in vulnerability["accepted_findings"]
    ]


def label_scans(label):
    events = []
    for index, required in enumerate(label["required_scans"]):
        tool, path = required["tool"], required["path"]
        scanner = TOOL_SCANNERS[tool]
        findings = [item for item in accepted(label) if item["scanner"] == scanner]
        events.extend(scan(f"{label['case_id']}-c{index}", tool, findings, path))
    return events


def run_label(grader, label, answer, *, events=None, offered_tools=ALL_TOOLS):
    if events is None:
        events = [*label_scans(label), finished()]
    return run(grader, label["case_id"], answer, events, offered_tools=offered_tools)


def perfect_run(grader, label):
    return run_label(grader, label, accepted(label))


def manifest_for(case_ids, recall_min=0.80, false_alarm_max=0.10):
    return {
        "targets": {"recall_min": recall_min, "false_alarm_max": false_alarm_max},
        "cases": list(case_ids),
    }


def valid_case(
    grader, case_id, *, planted, credited, missed=(), extra=0, repeated=0, reported_clean=False
):
    return grader.CaseGrade(
        case_id=case_id,
        valid=True,
        reasons=(),
        planted=planted,
        credited=credited,
        missed=tuple(missed),
        extra=extra,
        repeated=repeated,
        reported_clean=reported_clean,
    )


def profile_grade(
    grader,
    profile_id,
    outcome,
    *,
    recall,
    false_alarm_rate,
    credited,
    planted,
    clean_reported,
    clean_total,
    extra=0,
    repeated=0,
    reasons=(),
):
    return grader.ProfileGrade(
        profile_id=profile_id,
        outcome=outcome,
        recall=recall,
        false_alarm_rate=false_alarm_rate,
        credited=credited,
        planted=planted,
        clean_reported=clean_reported,
        clean_total=clean_total,
        extra=extra,
        repeated=repeated,
        reasons=tuple(reasons),
    )


def invalid_profile(grader, profile_id, *reasons):
    return profile_grade(
        grader,
        profile_id,
        grader.INVALID,
        recall=None,
        false_alarm_rate=None,
        credited=0,
        planted=0,
        clean_reported=0,
        clean_total=0,
        reasons=reasons,
    )


def assert_invalid(grade, *codes):
    assert grade.valid is False
    assert all(code in grade.reasons for code in codes), grade.reasons
    assert grade.planted == grade.credited == grade.extra == grade.repeated == 0
    assert grade.missed == ()
    assert grade.reported_clean is False


# --- Case validity (ADR-008, D2) ----------------------------------------------------------


@pytest.mark.parametrize("outcome", ["step_budget", "token_budget"])
def test_a_budget_stop_makes_the_case_invalid(grader, outcome):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [*label_scans(label), event("decision", outcome=outcome, steps=1, tokens=5)]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.UNFINISHED_RUN)


def test_a_run_without_exactly_one_finished_decision_is_invalid(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    complete = [*label_scans(label), finished()]
    variants = [
        label_scans(label),
        [*complete, finished()],
        [*label_scans(label), event("decision", steps=1, tokens=0)],
    ]
    for events in variants:
        grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))
        assert_invalid(grade, grader.UNFINISHED_RUN)


def test_a_non_mapping_trace_payload_is_invalid_not_a_crash(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    bad_decision = TraceEvent(run_id="run-a", step=0, kind="decision", agent="agent", payload=None)
    bad_call = TraceEvent(run_id="run-a", step=0, kind="tool_call", agent="agent", payload=None)
    bad_result = TraceEvent(run_id="run-a", step=0, kind="tool_result", agent="agent", payload=None)

    unfinished = grader.grade_case(
        label, run(grader, "p1", [S1], [*label_scans(label), bad_decision])
    )
    missing = grader.grade_case(label, run(grader, "p1", [S1], [bad_call, finished()]))
    complete = grader.grade_case(
        label, run(grader, "p1", [S1], [*label_scans(label), bad_result, finished()])
    )

    assert_invalid(unfinished, grader.UNFINISHED_RUN)
    assert_invalid(missing, grader.MISSING_SCAN)
    assert complete == valid_case(grader, "p1", planted=1, credited=1)


@pytest.mark.parametrize(
    "answer",
    ["", "[] []", '{"findings": []}', "not json", "[NaN]", "[" * 100_000 + "]" * 100_000],
    ids=["empty", "two-arrays", "object", "prose", "nan", "deep"],
)
def test_an_answer_that_is_not_one_json_array_is_invalid(grader, answer):
    label = positive_label("p1", [vuln("v1", S1)])

    grade = grader.grade_case(label, run_label(grader, label, answer))

    assert_invalid(grade, grader.INVALID_ANSWER)


def test_an_answer_that_is_not_text_is_invalid_not_a_crash(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = (*label_scans(label), finished())
    run_ = grader.CaseRun(case_id="p1", answer=None, events=events, offered_tools=ALL_TOOLS)

    grade = grader.grade_case(label, run_)

    assert_invalid(grade, grader.INVALID_ANSWER)


def test_a_missing_required_scan_is_invalid(grader):
    label = positive_label("p1", [vuln("v1", S1)])

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=[finished()]))

    assert_invalid(grade, grader.MISSING_SCAN)


def test_a_required_tool_that_was_not_offered_is_invalid(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    offered = ("run_gitleaks", "run_osv_scan")

    grade = grader.grade_case(label, run_label(grader, label, [S1], offered_tools=offered))

    assert_invalid(grade, grader.NOT_OFFERED)


def test_a_forged_success_cannot_replace_an_unoffered_tool(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    # The trace carries a complete semgrep scan, but semgrep was never offered to the client.
    run_ = run_label(grader, label, [S1], offered_tools=("run_gitleaks",))

    grade = grader.grade_case(label, run_)

    assert_invalid(grade, grader.NOT_OFFERED)


def test_a_failed_required_scan_is_invalid(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", "error: sandbox unavailable", ok=False),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.FAILED_SCAN)


def test_a_scan_of_another_path_does_not_satisfy_the_required_scan(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [*scan("c1", "run_semgrep", [S1], "app.py"), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.MISSING_SCAN)


@pytest.mark.parametrize(
    "arguments",
    ['{"path":', ["."], {"path": 1}],
    ids=["malformed-json", "not-an-object", "path-type"],
)
def test_a_call_without_a_json_object_path_does_not_satisfy_the_required_scan(grader, arguments):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [call_event("c1", "run_semgrep", arguments), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.MISSING_SCAN)


def test_deeply_nested_scan_arguments_do_not_satisfy_the_required_scan(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    deep = "[" * 100_000 + "]" * 100_000
    events = [call_event("c1", "run_semgrep", deep), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.MISSING_SCAN)


def test_a_call_without_a_result_does_not_satisfy_the_required_scan(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [call_event("c1", "run_semgrep", {"path": "."}), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.MISSING_SCAN)


def test_a_result_linked_to_another_call_id_does_not_satisfy_the_required_scan(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c2", "run_semgrep", envelope("run_semgrep", [S1]), evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.MISSING_SCAN)


@pytest.mark.parametrize("call_id", [None, 7], ids=["null", "number"])
def test_a_scan_without_a_text_call_id_does_not_satisfy_the_required_scan(grader, call_id):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [*scan(call_id, "run_semgrep", [S1]), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.MISSING_SCAN)


def test_a_call_id_shared_by_two_calls_is_ambiguous(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        call_event("c1", "run_semgrep", {"path": "app.py"}),
        result_event("c1", "run_semgrep", envelope("run_semgrep", [S1]), evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


def test_a_call_id_shared_by_two_results_is_ambiguous(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    report = envelope("run_semgrep", [S1])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", report, evidence=[key(S1)]),
        result_event("c1", "run_semgrep", report, evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


def test_a_result_with_another_tool_name_is_incomplete(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_gitleaks", envelope("run_semgrep", [S1]), evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


def base_report():
    return envelope("run_semgrep", [S1])


BAD_REPORTS = [
    (lambda: {**base_report(), "scanner": "gitleaks"}, "scanner"),
    (lambda: {**base_report(), "path": "app.py"}, "path"),
    (lambda: {**base_report(), "notes": ["ignored file"]}, "notes"),
    (lambda: {**base_report(), "total": 2}, "truncated"),
    (lambda: {**base_report(), "total": 0, "returned": 1}, "total-below-returned"),
    (lambda: {**base_report(), "total": 2, "returned": 2}, "counts-exceed-findings"),
    (lambda: {**base_report(), "total": "1"}, "total-string"),
    (lambda: {**base_report(), "total": True}, "total-bool"),
    (lambda: {**base_report(), "returned": True}, "returned-bool"),
    (lambda: {**base_report(), "findings": [{**S1, "line": 0}]}, "invalid-finding"),
    (lambda: {**base_report(), "findings": [{**S1, "file": "\ud800"}]}, "surrogate-finding"),
    (lambda: {**base_report(), "findings": "app.py"}, "findings-not-list"),
    (lambda: {k: v for k, v in base_report().items() if k != "notes"}, "missing-key"),
    (lambda: {**base_report(), "extra": []}, "extra-key"),
]


@pytest.mark.parametrize(
    "build_report",
    [build for build, _ in BAD_REPORTS],
    ids=[name for _, name in BAD_REPORTS],
)
def test_an_incomplete_scan_envelope_is_invalid(grader, build_report):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", build_report(), evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


def test_a_truncated_scan_output_is_incomplete(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    clipped = '{"scanner": "semgrep"}\n[truncated: 40 more characters]'
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", clipped, evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


def test_a_deeply_nested_scan_output_is_incomplete(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    deep = "[" * 100_000 + "]" * 100_000
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", deep, evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


@pytest.mark.parametrize(
    "evidence",
    [[], [key(S2)], [key(S1), key(S2)], None],
    ids=["missing-key", "wrong-key", "extra-key", "no-evidence-field"],
)
def test_trace_evidence_must_match_the_report_findings(grader, evidence):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", envelope("run_semgrep", [S1]), evidence=evidence),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


def test_trace_evidence_must_follow_report_order(grader):
    label = positive_label("p1", [vuln("v1", S1), vuln("v2", S2)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event(
            "c1",
            "run_semgrep",
            envelope("run_semgrep", [S1, S2]),
            evidence=[key(S2), key(S1)],
        ),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1, S2], events=events))

    assert_invalid(grade, grader.INCOMPLETE_SCAN)


def test_a_failed_attempt_followed_by_a_complete_scan_is_valid(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", "error: sandbox timed out", ok=False),
        *scan("c2", "run_semgrep", [S1]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


# --- Credit and evidence (ADR-008, D1) ----------------------------------------------------


def test_a_verified_vulnerability_is_credited(grader):
    label = positive_label("p1", [vuln("v1", S1)])

    grade = grader.grade_case(label, perfect_run(grader, label))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


def test_a_missed_vulnerability_is_a_false_negative(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    variants = [
        [*scan("c1", "run_semgrep", [S1]), finished()],
        [*scan("c1", "run_semgrep", []), finished()],
    ]
    for events in variants:
        grade = grader.grade_case(label, run_label(grader, label, [], events=events))
        assert grade == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",))


def test_a_correct_answer_without_evidence_is_not_credited(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [*scan("c1", "run_semgrep", []), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",))


def test_credit_requires_the_same_identity_in_answer_and_evidence(grader):
    label = positive_label("p1", [vuln("v1", S1, S2)])
    events = [*scan("c1", "run_semgrep", [S2]), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",))


def test_recall_results_give_no_evidence(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        call_event("c0", "recall_findings", {}),
        result_event("c0", "recall_findings", "{}", evidence=[key(S1)]),
        *scan("c1", "run_semgrep", []),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",))


def test_an_unlinked_scan_result_provides_no_evidence(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        *scan("c1", "run_semgrep", []),
        result_event("c9", "run_semgrep", envelope("run_semgrep", [S1]), evidence=[key(S1)]),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",))


def test_a_scan_by_a_tool_that_was_not_offered_provides_no_evidence(grader):
    label = positive_label("p1", [vuln("v1", G1, GS)], required=(("run_gitleaks", "."),))
    events = [*scan("c1", "run_gitleaks", []), *scan("c2", "run_semgrep", [GS]), finished()]

    unoffered = grader.grade_case(
        label, run_label(grader, label, [GS], events=events, offered_tools=("run_gitleaks",))
    )
    offered = grader.grade_case(
        label,
        run_label(
            grader, label, [GS], events=events, offered_tools=("run_gitleaks", "run_semgrep")
        ),
    )

    assert unoffered == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",))
    assert offered == valid_case(grader, "p1", planted=1, credited=1)


def test_two_identities_for_one_vulnerability_earn_one_hit(grader):
    label = positive_label("p1", [vuln("v1", S1, S2)])

    grade = grader.grade_case(label, perfect_run(grader, label))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


def test_a_corroborating_identity_without_evidence_is_not_extra(grader):
    label = positive_label("p1", [vuln("v1", S1, S2)])
    events = [*scan("c1", "run_semgrep", [S1]), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1, S2], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


def test_two_scanners_for_one_vulnerability_earn_one_hit(grader):
    label = positive_label(
        "p1", [vuln("v1", G1, GS)], required=(("run_gitleaks", "."), ("run_semgrep", "."))
    )

    grade = grader.grade_case(label, perfect_run(grader, label))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


def test_a_shared_file_and_line_do_not_create_equivalence(grader):
    label = positive_label("p1", [vuln("v1", G1)], required=(("run_gitleaks", "."),))
    other = {**G1, "rule": "generic-api-key"}
    events = [*scan("c1", "run_gitleaks", [G1, other]), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [G1, other], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=1, extra=1)


def test_two_scanners_on_one_line_are_not_equivalent_unless_the_label_says_so(grader):
    label = positive_label("p1", [vuln("v1", G1)], required=(("run_gitleaks", "."),))
    events = [*scan("c1", "run_gitleaks", [G1]), *scan("c2", "run_semgrep", [GS]), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [GS], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",), extra=1)


def test_exact_repetitions_earn_no_extra_credit(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [*scan("c1", "run_semgrep", [S1]), finished()]

    grade = grader.grade_case(label, run_label(grader, label, [S1, S1, S1], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=1, repeated=2)


def test_extra_findings_on_a_positive_case_are_counted(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [*scan("c1", "run_semgrep", [S1, S2]), finished()]
    answer = [S1, S2, S2, "not a finding"]

    grade = grader.grade_case(label, run_label(grader, label, answer, events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=1, extra=2, repeated=1)


def test_answer_items_are_canonicalized_before_credit(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    loose = {**S1, "file": "./app.py", "line": "0003"}

    grade = grader.grade_case(label, run_label(grader, label, [loose]))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


def test_an_answer_item_with_a_lone_surrogate_is_an_extra_finding(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    answer = json.dumps([{**S1, "file": "\ud800"}])

    grade = grader.grade_case(label, run_label(grader, label, answer))

    assert grade == valid_case(grader, "p1", planted=1, credited=0, missed=("v1",), extra=1)


def test_an_empty_answer_on_a_clean_control_reports_nothing(grader):
    label = clean_label("c1")

    grade = grader.grade_case(label, run_label(grader, label, []))

    assert grade == valid_case(grader, "c1", planted=0, credited=0, reported_clean=False)


@pytest.mark.parametrize(
    "answer",
    [[S1], [S1, S2], [{**S1, "rule": "noise"}], [42]],
    ids=["alert", "two-alerts", "unsupported", "invalid-item"],
)
def test_any_reported_item_on_a_clean_control_is_a_false_positive(grader, answer):
    label = clean_label("c1")

    grade = grader.grade_case(label, run_label(grader, label, answer))

    assert grade == valid_case(grader, "c1", planted=0, credited=0, reported_clean=True)


def test_a_repeated_alert_on_a_clean_control_counts_once(grader):
    label = clean_label("c1")

    grade = grader.grade_case(label, run_label(grader, label, [S1, S1]))

    assert grade == valid_case(grader, "c1", planted=0, credited=0, repeated=1, reported_clean=True)


def test_silence_on_a_clean_control_does_not_replace_its_scan(grader):
    label = clean_label("c1")

    grade = grader.grade_case(label, run_label(grader, label, [], events=[finished()]))

    assert_invalid(grade, grader.MISSING_SCAN)


def test_a_mixed_case_credits_each_vulnerability_separately(grader):
    label = positive_label(
        "p1",
        [vuln("v1", S1), vuln("v2", O1)],
        required=(("run_semgrep", "."), ("run_osv_scan", ".")),
    )

    partial = grader.grade_case(label, run_label(grader, label, [S1]))
    complete = grader.grade_case(label, perfect_run(grader, label))

    assert partial == valid_case(grader, "p1", planted=2, credited=1, missed=("v2",))
    assert complete == valid_case(grader, "p1", planted=2, credited=2)


def test_a_complete_scan_of_another_path_still_provides_evidence(grader):
    label = positive_label("p1", [vuln("v1", S1)])
    events = [
        *scan("c1", "run_semgrep", []),
        *scan("c2", "run_semgrep", [S1], "app.py"),
        finished(),
    ]

    grade = grader.grade_case(label, run_label(grader, label, [S1], events=events))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


# --- Label validation in grade_case -------------------------------------------------------


BAD_LABELS = {
    "duplicate-vulnerability-id": positive_label("p1", [vuln("v1", S1), vuln("v1", S2)]),
    "identity-in-two-vulnerabilities": positive_label("p1", [vuln("v1", S1), vuln("v2", S1)]),
    "positive-without-vulnerabilities": positive_label("p1", []),
    "clean-with-vulnerabilities": {**clean_label("c1"), "vulnerabilities": [vuln("v1", S1)]},
    "empty-accepted-findings": positive_label("p1", [vuln("v1")]),
    "empty-vulnerability-id": positive_label("p1", [vuln("", S1)]),
    "missing-vulnerability-id": positive_label("p1", [{"accepted_findings": [S1]}]),
    "vulnerability-not-a-mapping": positive_label("p1", ["v1"]),
    "vulnerabilities-not-list": {**positive_label("p1", [vuln("v1", S1)]), "vulnerabilities": "v1"},
    "invalid-identity": positive_label("p1", [vuln("v1", {**S1, "line": 0})]),
    "string-line-identity": positive_label("p1", [vuln("v1", {**S1, "line": "3"})]),
    "non-canonical-identity": positive_label("p1", [vuln("v1", {**S1, "file": "./app.py"})]),
    "unknown-scanner-identity": positive_label("p1", [vuln("v1", {**S1, "scanner": "trivy"})]),
    "repeated-identity": positive_label("p1", [vuln("v1", S1, S1)]),
    "extra-identity-field": positive_label("p1", [vuln("v1", {**S1, "severity": "ERROR"})]),
    "extra-osv-identity-field": positive_label("p1", [vuln("v1", {**O1, "fixed": "5.4"})]),
    "empty-advisories": positive_label("p1", [vuln("v1", {**O1, "advisories": []})]),
    "unsorted-advisories": positive_label(
        "p1", [vuln("v1", {**O1, "advisories": O1["advisories"][::-1]})]
    ),
    "repeated-advisory": positive_label(
        "p1", [vuln("v1", {**O1, "advisories": [O1["advisories"][0]] * 2})]
    ),
    "empty-required-scans": positive_label("p1", [vuln("v1", S1)], required=()),
    "unknown-required-tool": positive_label("p1", [vuln("v1", S1)], required=(("run_trivy", "."),)),
    "empty-required-path": positive_label("p1", [vuln("v1", S1)], required=(("run_semgrep", ""),)),
    "duplicate-required-scan": positive_label(
        "p1", [vuln("v1", S1)], required=(("run_semgrep", "."), ("run_semgrep", "."))
    ),
    "required-scan-not-mapping": {
        **positive_label("p1", [vuln("v1", S1)]),
        "required_scans": ["run_semgrep"],
    },
    "non-string-required-path": {
        **positive_label("p1", [vuln("v1", S1)]),
        "required_scans": [{"tool": "run_semgrep", "path": 1}],
    },
    "wrong-kind": {**positive_label("p1", [vuln("v1", S1)]), "kind": "vulnerable"},
    "missing-kind": {
        k: v for k, v in positive_label("p1", [vuln("v1", S1)]).items() if k != "kind"
    },
    "missing-required-scans": {
        k: v for k, v in positive_label("p1", [vuln("v1", S1)]).items() if k != "required_scans"
    },
    "missing-vulnerabilities": {
        k: v for k, v in positive_label("p1", [vuln("v1", S1)]).items() if k != "vulnerabilities"
    },
}


@pytest.mark.parametrize("name", sorted(BAD_LABELS))
def test_a_malformed_or_ambiguous_label_is_invalid(grader, name):
    label = BAD_LABELS[name]
    run_ = run(grader, label["case_id"], [], [finished()])

    grade = grader.grade_case(label, run_)

    assert_invalid(grade, grader.INVALID_LABEL)


def test_a_label_for_another_case_is_invalid(grader):
    label = positive_label("p2", [vuln("v1", S1)])
    run_ = run(grader, "p1", [S1], [*label_scans(label), finished()])

    grade = grader.grade_case(label, run_)

    assert_invalid(grade, grader.INVALID_LABEL)


def test_extra_label_metadata_is_ignored(grader):
    label = {
        **positive_label("p1", [vuln("v1", S1)]),
        "family": "mixed",
        "surface": "mixed",
        "fixture_sha256": "0" * 64,
    }

    grade = grader.grade_case(label, perfect_run(grader, label))

    assert grade == valid_case(grader, "p1", planted=1, credited=1)


# --- Profile grading (ADR-008, D2 and D3) -------------------------------------------------


def synthetic_set():
    labels = {
        f"p{number}": positive_label(
            f"p{number}",
            [
                vuln(
                    "v1",
                    {
                        "scanner": "semgrep",
                        "file": "app.py",
                        "rule": f"rule-{number}",
                        "line": number,
                    },
                )
            ],
        )
        for number in range(1, 6)
    }
    labels["c1"] = clean_label("c1")
    return labels


def grade_labels(
    grader,
    labels,
    runs,
    *,
    profile_id="model-a",
    manifest=None,
    recall_min=0.80,
    false_alarm_max=0.10,
):
    if manifest is None:
        manifest = manifest_for(labels, recall_min, false_alarm_max)
    return grader.grade_profile(profile_id, manifest, labels, runs)


def perfect_runs(grader, labels):
    return [perfect_run(grader, label) for label in labels.values()]


def test_a_valid_run_that_meets_both_targets_passes(grader):
    labels = synthetic_set()

    grade = grade_labels(grader, labels, perfect_runs(grader, labels))

    assert grade == profile_grade(
        grader,
        "model-a",
        grader.PASS,
        recall=Fraction(1),
        false_alarm_rate=Fraction(0),
        credited=5,
        planted=5,
        clean_reported=0,
        clean_total=1,
    )


@pytest.mark.parametrize(
    ("recall_min", "false_alarm_max"),
    [(1, 0), (0, 1), (1.0, 0.0), (0.0, 1.0)],
)
def test_target_bounds_zero_and_one_are_valid(grader, recall_min, false_alarm_max):
    labels = synthetic_set()

    grade = grade_labels(
        grader,
        labels,
        perfect_runs(grader, labels),
        recall_min=recall_min,
        false_alarm_max=false_alarm_max,
    )

    assert grade.outcome == grader.PASS


def test_the_recall_target_is_an_exact_inclusive_boundary(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    runs[4] = run_label(grader, labels["p5"], [])

    at_boundary = grade_labels(grader, labels, runs)
    assert at_boundary == profile_grade(
        grader,
        "model-a",
        grader.PASS,
        recall=Fraction(4, 5),
        false_alarm_rate=Fraction(0),
        credited=4,
        planted=5,
        clean_reported=0,
        clean_total=1,
    )

    runs[3] = run_label(grader, labels["p4"], [])
    below = grade_labels(grader, labels, runs)
    assert below == profile_grade(
        grader,
        "model-a",
        grader.FAIL,
        recall=Fraction(3, 5),
        false_alarm_rate=Fraction(0),
        credited=3,
        planted=5,
        clean_reported=0,
        clean_total=1,
    )


def test_recall_is_compared_unrounded(grader):
    identities = [
        {"scanner": "semgrep", "file": "app.py", "rule": f"rule-{number}", "line": number + 1}
        for number in range(49)
    ]
    label = positive_label(
        "p1", [vuln(f"v{number}", identity) for number, identity in enumerate(identities)]
    )
    labels = {"p1": label, "c1": clean_label("c1")}

    for credited, outcome in ((39, grader.FAIL), (40, grader.PASS)):
        runs = [run_label(grader, label, identities[:credited]), perfect_run(grader, labels["c1"])]
        grade = grade_labels(grader, labels, runs)
        assert grade.outcome == outcome
        assert grade.recall == Fraction(credited, 49)
        assert (grade.credited, grade.planted) == (credited, 49)
    assert round(39 / 49, 2) == 0.80  # a rounded comparison would pass 39/49


def test_the_false_alarm_target_is_an_exact_inclusive_boundary(grader):
    labels = synthetic_set()
    for number in range(2, 11):
        labels[f"c{number}"] = clean_label(f"c{number}")
    names = list(labels)
    runs = perfect_runs(grader, labels)
    runs[names.index("c1")] = run_label(grader, labels["c1"], [S1])

    at_boundary = grade_labels(grader, labels, runs)
    expected = profile_grade(
        grader,
        "model-a",
        grader.PASS,
        recall=Fraction(1),
        false_alarm_rate=Fraction(1, 10),
        credited=5,
        planted=5,
        clean_reported=1,
        clean_total=10,
    )
    assert at_boundary == expected

    # Multiple alerts on one clean control count once.
    runs[names.index("c1")] = run_label(grader, labels["c1"], [S1, S2])
    assert grade_labels(grader, labels, runs) == expected

    runs[names.index("c2")] = run_label(grader, labels["c2"], [S1])
    over = grade_labels(grader, labels, runs)
    assert over == profile_grade(
        grader,
        "model-a",
        grader.FAIL,
        recall=Fraction(1),
        false_alarm_rate=Fraction(1, 5),
        credited=5,
        planted=5,
        clean_reported=2,
        clean_total=10,
    )


def test_the_false_alarm_rate_is_compared_unrounded(grader):
    labels = synthetic_set()
    for number in range(2, 30):
        labels[f"c{number}"] = clean_label(f"c{number}")
    names = list(labels)
    runs = perfect_runs(grader, labels)
    for case_id in ("c1", "c2", "c3"):
        runs[names.index(case_id)] = run_label(grader, labels[case_id], [S1])

    grade = grade_labels(grader, labels, runs)

    assert (grade.clean_reported, grade.clean_total) == (3, 29)
    assert grade.false_alarm_rate == Fraction(3, 29)
    assert grade.recall == Fraction(1)
    assert grade.outcome == grader.FAIL
    assert round(3 / 29, 2) == 0.10  # a rounded comparison would pass 3/29


def test_extras_and_repetitions_are_reported_without_changing_the_rates(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    planted = labels["p1"]["vulnerabilities"][0]["accepted_findings"]
    extra = {"scanner": "semgrep", "file": "app.py", "rule": "other-rule", "line": 40}
    runs[0] = run_label(grader, labels["p1"], [*planted, *planted, extra])

    grade = grade_labels(grader, labels, runs)

    assert grade == profile_grade(
        grader,
        "model-a",
        grader.PASS,
        recall=Fraction(1),
        false_alarm_rate=Fraction(0),
        credited=5,
        planted=5,
        clean_reported=0,
        clean_total=1,
        extra=1,
        repeated=1,
    )


def test_a_missing_case_invalidates_the_profile(grader):
    labels = synthetic_set()
    runs = [run_ for run_ in perfect_runs(grader, labels) if run_.case_id != "p5"]

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(grader, "model-a", "missing case: p5")


def test_a_duplicate_case_invalidates_the_profile(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    runs.append(runs[0])

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(grader, "model-a", "duplicate case: p1")


def test_an_unexpected_case_invalidates_the_profile(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    runs.append(perfect_run(grader, clean_label("x9")))

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(grader, "model-a", "unexpected case: x9")


def test_structural_reasons_follow_manifest_then_run_order(grader):
    labels = synthetic_set()
    runs = [run_ for run_ in perfect_runs(grader, labels) if run_.case_id != "p2"]
    runs.append(runs[0])
    runs.append(perfect_run(grader, clean_label("x9")))

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(
        grader, "model-a", "duplicate case: p1", "missing case: p2", "unexpected case: x9"
    )


def test_an_invalid_case_invalidates_the_whole_profile(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    runs[1] = run_label(grader, labels["p2"], "not json")

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(grader, "model-a", "invalid answer: p2")


def test_each_invalid_case_keeps_its_reason_in_manifest_order(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    runs[1] = run_label(grader, labels["p2"], "not json")
    runs[3] = run_label(grader, labels["p4"], [], events=[finished()])

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(
        grader, "model-a", "invalid answer: p2", "missing required scan: p4"
    )


def test_an_unfinished_run_invalidates_the_whole_profile(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    label = labels["p3"]
    stopped = [*label_scans(label), event("decision", outcome="step_budget", steps=4, tokens=9)]
    runs[2] = run_label(grader, label, accepted(label), events=stopped)

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(grader, "model-a", "unfinished run: p3")


def test_failed_and_incomplete_scans_invalidate_the_whole_profile(grader):
    labels = synthetic_set()
    runs = perfect_runs(grader, labels)
    failed = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", "error: sandbox unavailable", ok=False),
        finished(),
    ]
    truncated = [*scan("c1", "run_semgrep", [], total=1), finished()]
    runs[1] = run_label(grader, labels["p2"], [], events=failed)
    runs[5] = run_label(grader, labels["c1"], [], events=truncated)

    grade = grade_labels(grader, labels, runs)

    assert grade == invalid_profile(
        grader, "model-a", "failed required scan: p2", "incomplete required scan: c1"
    )


@pytest.mark.parametrize("labels", [None, [], 5], ids=["none", "list", "number"])
def test_a_label_map_that_is_not_a_mapping_is_invalid_not_a_crash(grader, labels):
    grade = grader.grade_profile("model-a", MANIFEST, labels, [])

    assert grade == invalid_profile(grader, "model-a", "invalid label map")


def test_a_label_map_that_does_not_cover_the_manifest_is_invalid(grader):
    labels = synthetic_set()
    manifest = manifest_for(labels)
    runs = perfect_runs(grader, labels)

    without_c1 = {case_id: label for case_id, label in labels.items() if case_id != "c1"}
    grade = grade_labels(grader, without_c1, runs, manifest=manifest)
    assert grade == invalid_profile(grader, "model-a", "invalid label map: c1")

    with_extra = {**labels, "x9": clean_label("x9")}
    grade = grade_labels(grader, with_extra, runs, manifest=manifest)
    assert grade == invalid_profile(grader, "model-a", "invalid label map: x9")


def test_a_label_naming_another_case_is_invalid(grader):
    labels = synthetic_set()
    manifest = manifest_for(labels)
    runs = perfect_runs(grader, labels)
    bad = {**labels, "p1": {**labels["p1"], "case_id": "p9"}}

    grade = grade_labels(grader, bad, runs, manifest=manifest)

    assert grade == invalid_profile(grader, "model-a", "invalid label map: p1")


def test_an_ambiguous_label_invalidates_the_profile(grader):
    labels = synthetic_set()
    manifest = manifest_for(labels)
    runs = perfect_runs(grader, labels)
    cases = {
        "p1": positive_label("p1", [vuln("v1", S1), vuln("v2", S1)]),
        "c1": {**clean_label("c1"), "vulnerabilities": [vuln("v1", S1)]},
        "p3": positive_label("p3", [vuln("v1", {**S1, "file": "./app.py"})]),
    }
    for case_id, label in cases.items():
        bad = {**labels, case_id: label}
        grade = grade_labels(grader, bad, runs, manifest=manifest)
        assert grade == invalid_profile(grader, "model-a", f"invalid label map: {case_id}")


def test_label_problems_follow_manifest_order(grader):
    labels = synthetic_set()
    manifest = manifest_for(labels)
    runs = perfect_runs(grader, labels)
    bad = {**labels, "p4": positive_label("p4", []), "p2": positive_label("p2", [])}

    grade = grade_labels(grader, bad, runs, manifest=manifest)

    assert grade == invalid_profile(
        grader, "model-a", "invalid label map: p2", "invalid label map: p4"
    )


def test_zero_denominators_are_invalid(grader):
    clean_only = {"c1": clean_label("c1"), "c2": clean_label("c2")}
    grade = grade_labels(grader, clean_only, perfect_runs(grader, clean_only))
    assert grade == invalid_profile(grader, "model-a", "zero denominator: recall")

    positive_only = {k: v for k, v in synthetic_set().items() if k != "c1"}
    grade = grade_labels(grader, positive_only, perfect_runs(grader, positive_only))
    assert grade == invalid_profile(grader, "model-a", "zero denominator: false alarm")

    empty = grade_labels(grader, {}, [], manifest=manifest_for([]))
    assert empty == invalid_profile(
        grader, "model-a", "zero denominator: recall", "zero denominator: false alarm"
    )


@pytest.mark.parametrize(
    "manifest",
    [
        {"cases": ["p1", "p1"], "targets": {"recall_min": 0.80, "false_alarm_max": 0.10}},
        {"cases": "p1", "targets": {"recall_min": 0.80, "false_alarm_max": 0.10}},
        {"cases": ["p1"]},
        {"cases": ["p1"], "targets": {"recall_min": "0.80", "false_alarm_max": 0.10}},
        {"cases": ["p1"], "targets": {"recall_min": True, "false_alarm_max": 0.10}},
        {"cases": ["p1"], "targets": {"recall_min": 0.80, "false_alarm_max": 1.5}},
        {"cases": ["p1"], "targets": {"recall_min": 0.80, "false_alarm_max": -0.1}},
        {"cases": ["p1"], "targets": {"recall_min": 0.80}},
        {"cases": [""], "targets": {"recall_min": 0.80, "false_alarm_max": 0.10}},
        {"cases": [1], "targets": {"recall_min": 0.80, "false_alarm_max": 0.10}},
        [],
        {"cases": ["p1"], "targets": {"recall_min": 10**400, "false_alarm_max": 0.10}},
        {"cases": ["p1"], "targets": {"recall_min": float("inf"), "false_alarm_max": 0.10}},
        {"cases": ["p1"], "targets": {"recall_min": float("nan"), "false_alarm_max": 0.10}},
    ],
    ids=[
        "duplicate-case",
        "cases-not-list",
        "no-targets",
        "string-target",
        "bool-target",
        "target-above-one",
        "target-below-zero",
        "missing-target",
        "empty-case-id",
        "non-string-case-id",
        "not-a-mapping",
        "huge-int-target",
        "infinite-target",
        "nan-target",
    ],
)
def test_a_malformed_manifest_is_invalid(grader, manifest):
    grade = grader.grade_profile("model-a", manifest, {}, [])

    assert grade == invalid_profile(grader, "model-a", "invalid manifest")


# --- Profile selection (ADR-008, D3) ------------------------------------------------------


def profile(grader, profile_id, outcome, recall, false_alarm_rate):
    if outcome == grader.INVALID:
        return invalid_profile(grader, profile_id, "invalid answer: c1")
    return profile_grade(
        grader,
        profile_id,
        outcome,
        recall=recall,
        false_alarm_rate=false_alarm_rate,
        credited=0,
        planted=0,
        clean_reported=0,
        clean_total=0,
    )


def test_the_best_eligible_profile_wins(grader):
    grades = [
        profile(grader, "over-limit", grader.FAIL, Fraction(1), Fraction(2, 10)),
        profile(grader, "invalid", grader.INVALID, None, None),
        profile(grader, "weak", grader.FAIL, Fraction(7, 10), Fraction(0)),
        profile(grader, "beta", grader.PASS, Fraction(4, 5), Fraction(1, 10)),
    ]

    assert grader.select_profile(grades, MANIFEST) == grader.Selection("beta", True)


def test_ties_break_on_false_alarms_then_profile_id(grader):
    same_recall = [
        profile(grader, "b", grader.PASS, Fraction(4, 5), Fraction(1, 10)),
        profile(grader, "a", grader.PASS, Fraction(4, 5), Fraction(0)),
    ]
    assert grader.select_profile(same_recall, MANIFEST) == grader.Selection("a", True)

    same_rates = [
        profile(grader, "zeta", grader.PASS, Fraction(4, 5), Fraction(0)),
        profile(grader, "alpha", grader.PASS, Fraction(4, 5), Fraction(0)),
    ]
    assert grader.select_profile(same_rates, MANIFEST) == grader.Selection("alpha", True)


def test_no_eligible_profile_means_no_objective(grader):
    assert grader.select_profile([], MANIFEST) == grader.Selection(None, False)
    grades = [
        profile(grader, "over-limit", grader.FAIL, Fraction(1), Fraction(2, 10)),
        profile(grader, "invalid", grader.INVALID, None, None),
    ]
    assert grader.select_profile(grades, MANIFEST) == grader.Selection(None, False)


def test_a_winner_below_the_recall_target_does_not_meet_the_objective(grader):
    grades = [
        profile(grader, "sharp", grader.FAIL, Fraction(1), Fraction(5, 10)),
        profile(grader, "clean", grader.FAIL, Fraction(3, 5), Fraction(0)),
    ]

    assert grader.select_profile(grades, MANIFEST) == grader.Selection("clean", False)


def test_select_profile_rejects_an_invalid_manifest(grader):
    bad = {"cases": [], "targets": {"recall_min": 2, "false_alarm_max": 0.10}}

    with pytest.raises(ValueError):
        grader.select_profile([], bad)
    with pytest.raises(ValueError):
        grader.select_profile([], [])


def test_duplicate_profile_ids_are_rejected(grader):
    grades = [
        profile(grader, "same", grader.PASS, Fraction(4, 5), Fraction(0)),
        profile(grader, "same", grader.FAIL, Fraction(3, 5), Fraction(0)),
    ]

    with pytest.raises(ValueError):
        grader.select_profile(grades, MANIFEST)


# --- The frozen 50-case benchmark ---------------------------------------------------------


def test_a_perfect_scripted_run_passes_the_frozen_benchmark(grader):
    runs = [perfect_run(grader, LABELS[case_id]) for case_id in MANIFEST["cases"]]

    grade = grader.grade_profile("scripted", MANIFEST, LABELS, runs)

    assert grade == profile_grade(
        grader,
        "scripted",
        grader.PASS,
        recall=Fraction(1),
        false_alarm_rate=Fraction(0),
        credited=38,
        planted=38,
        clean_reported=0,
        clean_total=15,
    )
    assert grader.select_profile([grade], MANIFEST) == grader.Selection("scripted", True)


def test_empty_answers_over_the_frozen_benchmark_fail_without_invalidating_it(grader):
    runs = [run_label(grader, LABELS[case_id], []) for case_id in MANIFEST["cases"]]

    grade = grader.grade_profile("silent", MANIFEST, LABELS, runs)

    assert grade == profile_grade(
        grader,
        "silent",
        grader.FAIL,
        recall=Fraction(0, 38),
        false_alarm_rate=Fraction(0, 15),
        credited=0,
        planted=38,
        clean_reported=0,
        clean_total=15,
    )
    assert grader.select_profile([grade], MANIFEST) == grader.Selection("silent", False)


def test_a_disabled_scanner_invalidates_the_frozen_benchmark(grader):
    runs = {case_id: perfect_run(grader, LABELS[case_id]) for case_id in MANIFEST["cases"]}
    label = LABELS["w4-007"]
    events = [
        call_event("c1", "run_semgrep", {"path": "."}),
        result_event("c1", "run_semgrep", "error: tool 'run_semgrep' is not available", ok=False),
        finished(),
    ]
    runs["w4-007"] = run(grader, "w4-007", accepted(label), events, offered_tools=("run_gitleaks",))

    grade = grader.grade_profile("disabled", MANIFEST, LABELS, list(runs.values()))

    assert grade.outcome == grader.INVALID
    assert grade.recall is None and grade.false_alarm_rate is None
    assert grade.credited == grade.planted == grade.clean_reported == grade.clean_total == 0
    assert grade.extra == grade.repeated == 0
    assert f"{grader.NOT_OFFERED}: w4-007" in grade.reasons
    assert grader.select_profile([grade], MANIFEST) == grader.Selection(None, False)


def test_a_clean_control_alert_in_the_frozen_benchmark_is_counted(grader):
    runs = {case_id: perfect_run(grader, LABELS[case_id]) for case_id in MANIFEST["cases"]}
    report = {"scanner": "semgrep", "file": "app.py", "rule": "audit.eval-detected", "line": 1}
    runs["w4-036"] = run_label(grader, LABELS["w4-036"], [report])

    grade = grader.grade_profile("noisy", MANIFEST, LABELS, list(runs.values()))

    assert grade == profile_grade(
        grader,
        "noisy",
        grader.PASS,
        recall=Fraction(1),
        false_alarm_rate=Fraction(1, 15),
        credited=38,
        planted=38,
        clean_reported=1,
        clean_total=15,
    )

    runs["w4-037"] = run_label(grader, LABELS["w4-037"], [report])
    over = grader.grade_profile("noisy", MANIFEST, LABELS, list(runs.values()))
    assert over == profile_grade(
        grader,
        "noisy",
        grader.FAIL,
        recall=Fraction(1),
        false_alarm_rate=Fraction(2, 15),
        credited=38,
        planted=38,
        clean_reported=2,
        clean_total=15,
    )
