"""ADR-008: the deterministic CI gate that connects the frozen benchmark to its grader."""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import contextmanager
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from veritriage.agent.mcp_tools import open_scan_tools
from veritriage.llm.client import Message, ToolSpec
from veritriage.mcp.server import SCAN_TOOLS
from veritriage.routing import route_check
from veritriage.tools.sandbox import Outcome
from veritriage.trace import read_trace

ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = ROOT / "evals" / "cases" / "week4-benchmark"
SCAN_TOOL_NAMES = tuple(SCAN_TOOLS)
ARGV_SCANNERS = {"gitleaks": "gitleaks", "semgrep": "semgrep", "osv-scanner": "osv"}
LOCKFILES = {"requirements.txt", "package-lock.json"}


def load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def evals(pytestconfig):
    return load("week4_eval", pytestconfig.rootpath / "scripts" / "week4_eval.py")


@pytest.fixture(scope="module")
def grader(pytestconfig):
    return load("week4_eval_grader", pytestconfig.rootpath / "evals" / "graders" / "benchmark.py")


@pytest.fixture(scope="module")
def fixture_script(pytestconfig):
    return load("week4_eval_fixture", pytestconfig.rootpath / "scripts" / "week4_fixture.py")


@pytest.fixture
def lab(fixture_script, tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    monkeypatch.setattr(fixture_script, "FIXTURES", fixtures)
    return fixture_script


def frozen_labels() -> dict[str, Any]:
    manifest = json.loads((BENCHMARK / "manifest.json").read_text(encoding="utf-8"))
    return {
        case_id: json.loads(
            (BENCHMARK / "cases" / case_id / "expected.json").read_text(encoding="utf-8")
        )
        for case_id in manifest["cases"]
    }


LABELS = frozen_labels()


def identities(label: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        identity
        for vulnerability in label["vulnerabilities"]
        for identity in vulnerability["accepted_findings"]
    ]


class LabelRunner:
    """Stands in for the sandbox: answers each scanner with raw output from the frozen labels."""

    def __init__(self, fixture_script, labels):
        self._labels = labels
        self._cases = {}
        for case_id in fixture_script.case_ids():
            files = fixture_script.case_files(case_id)
            self._cases[tuple(sorted(files.items()))] = case_id

    def run(self, repo: Path, argv: list[str]) -> Outcome:
        files = tuple(sorted((path.name, path.read_bytes()) for path in repo.iterdir()))
        case_id = self._cases[files]
        return self._report(ARGV_SCANNERS[argv[0]], case_id, {name for name, _ in files})

    def _report(self, scanner: str, case_id: str, names: set[str]) -> Outcome:
        if scanner == "gitleaks":
            return self._gitleaks(case_id)
        if scanner == "semgrep":
            return self._semgrep(case_id)
        return self._osv(case_id, names)

    def _gitleaks(self, case_id: str) -> Outcome:
        leaks = [
            {
                "RuleID": item["rule"],
                "Description": "Synthetic finding.",
                "StartLine": item["line"],
                "EndLine": item["line"],
                "File": "/workspace/" + item["file"],
                "Entropy": 0.0,
            }
            for item in identities(self._labels[case_id])
            if item["scanner"] == "gitleaks"
        ]
        return Outcome(0, json.dumps(leaks), "")

    def _semgrep(self, case_id: str) -> Outcome:
        results = [
            {
                "check_id": "opt.veritriage." + item["rule"],
                "path": "/workspace/" + item["file"],
                "start": {"line": item["line"], "col": 1, "offset": 0},
                "end": {"line": item["line"], "col": 2, "offset": 1},
                "extra": {"message": "Synthetic finding.", "severity": "ERROR", "metadata": {}},
            }
            for item in identities(self._labels[case_id])
            if item["scanner"] == "semgrep"
        ]
        return Outcome(0, json.dumps({"results": results}), "")

    def _osv(self, case_id: str, names: set[str]) -> Outcome:
        sources: dict[str, dict[tuple[str, str, str], list[dict[str, Any]]]] = {}
        for item in identities(self._labels[case_id]):
            if item["scanner"] != "osv":
                continue
            packages = sources.setdefault(item["file"], {})
            key = (item["package"], item["version"], item["ecosystem"])
            packages.setdefault(key, []).append(
                {"ids": list(item["advisories"]), "aliases": [], "max_severity": None}
            )
        if not sources:
            if not names & LOCKFILES:
                return Outcome(128, "", "osv found no lockfile under that path")
            return Outcome(0, json.dumps({"results": []}), "")
        results = [
            {
                "source": {"path": "/workspace/" + file, "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": name, "version": version, "ecosystem": ecosystem},
                        "groups": groups,
                        "vulnerabilities": [],
                    }
                    for (name, version, ecosystem), groups in packages.items()
                ],
            }
            for file, packages in sources.items()
        ]
        return Outcome(1, json.dumps({"results": results}), "")


class SilentRunner(LabelRunner):
    """Completes every scan with an empty report, so the answer reports nothing."""

    def _report(self, scanner: str, case_id: str, names: set[str]) -> Outcome:
        if scanner == "gitleaks":
            return Outcome(0, "[]", "")
        if scanner == "osv" and not names & LOCKFILES:
            return Outcome(128, "", "osv found no lockfile under that path")
        return Outcome(0, json.dumps({"results": []}), "")


class NoisyRunner(LabelRunner):
    """Adds one unsupported semgrep alert on two clean controls."""

    NOISY = frozenset({"w4-036", "w4-037"})

    def _report(self, scanner: str, case_id: str, names: set[str]) -> Outcome:
        outcome = super()._report(scanner, case_id, names)
        if scanner != "semgrep" or case_id not in self.NOISY:
            return outcome
        report = json.loads(outcome.stdout)
        report["results"].append(
            {
                "check_id": "opt.veritriage.synthetic.alert",
                "path": "/workspace/" + sorted(names)[0],
                "start": {"line": 1, "col": 1, "offset": 0},
                "end": {"line": 1, "col": 2, "offset": 1},
                "extra": {"message": "Synthetic alert.", "severity": "INFO", "metadata": {}},
            }
        )
        return Outcome(outcome.returncode, json.dumps(report), outcome.stderr)


def envelope(scanner: str, findings: list[Any]) -> str:
    return json.dumps(
        {
            "scanner": scanner,
            "path": ".",
            "total": len(findings),
            "returned": len(findings),
            "findings": findings,
            "notes": [],
        }
    )


def tool_message(content: str, call_id: str = "c1") -> Message:
    return Message(role="tool", content=content, tool_call_id=call_id)


def specs(*names: str) -> list[ToolSpec]:
    return [ToolSpec(name=name, description="", parameters={"type": "object"}) for name in names]


def profile_grade(grader, outcome, *reasons):
    valid = outcome != grader.INVALID
    return grader.ProfileGrade(
        profile_id="scripted",
        outcome=outcome,
        recall=Fraction(1) if valid else None,
        false_alarm_rate=Fraction(0) if valid else None,
        credited=38 if valid else 0,
        planted=38 if valid else 0,
        clean_reported=0,
        clean_total=15 if valid else 0,
        extra=0,
        repeated=0,
        reasons=reasons,
    )


def write_manifest(directory: Path, content: Any) -> None:
    (directory / "manifest.json").write_text(json.dumps(content), encoding="utf-8")


def copy_label(case_id: str, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    text = (BENCHMARK / "cases" / case_id / "expected.json").read_text(encoding="utf-8")
    (destination / "expected.json").write_text(text, encoding="utf-8")


TARGETS = {"recall_min": 0.80, "false_alarm_max": 0.10}


# --- The routing check of ADR-013, through the real loop and server ------------------------


def test_the_routing_check_follows_every_complete_answer(evals, grader, lab, tmp_path):
    runner = LabelRunner(lab, LABELS)

    for case_id, label in LABELS.items():
        run = evals.exercise_case(
            case_id,
            fixture_script=lab,
            grader=grader,
            open_tools=lambda root: open_scan_tools(root, runner),
            trace_dir=tmp_path,
        )
        assert route_check(run.answer, run.events, run.offered_tools).accepted, case_id

        silent = route_check("[]", run.events, run.offered_tools)
        assert silent.accepted == (label["kind"] == "clean"), case_id


# --- The scripted client ------------------------------------------------------------------


def test_scripted_client_asks_every_offered_scan_tool_to_scan_the_root(evals):
    client = evals.ScriptedClient()

    reply = client.complete(
        [Message(role="user", content="Scan the repository.")],
        specs("run_gitleaks", "run_semgrep", "run_osv_scan", "get_scan_capabilities"),
    )

    assert reply.text == ""
    assert reply.total_tokens == 0
    assert [call.name for call in reply.tool_calls] == list(SCAN_TOOL_NAMES)
    assert all(json.loads(call.arguments) == {"path": "."} for call in reply.tool_calls)
    assert len({call.id for call in reply.tool_calls}) == len(SCAN_TOOL_NAMES)


def test_scripted_client_finishes_with_an_empty_answer_when_no_scan_tool_is_offered(evals):
    client = evals.ScriptedClient()

    reply = client.complete(
        [Message(role="user", content="Scan the repository.")],
        specs("get_scan_capabilities", "read_finding"),
    )

    assert reply.tool_calls == ()
    assert json.loads(reply.text) == []


def test_scripted_client_reports_canonical_identities_from_every_scanner(evals):
    line = {
        "id": "semgrep-1",
        "rule": "python.lang.security.audit.eval-detected",
        "file": "app.py",
        "line": 3,
        "severity": "ERROR",
        "message": "eval",
    }
    leak = {
        "id": "gitleaks-1",
        "rule": "github-pat",
        "file": "config.py",
        "line": 1,
        "description": "token",
    }
    osv = {
        "id": "osv-1",
        "file": "requirements.txt",
        "package": "pyyaml",
        "version": "5.3.1",
        "ecosystem": "PyPI",
        "advisories": ["PYSEC-2021-142", "GHSA-8q59-q68h-6hv4", "GHSA-8q59-q68h-6hv4"],
        "aliases": [],
        "max_severity": "HIGH",
    }
    messages = [
        Message(role="user", content="Scan the repository."),
        tool_message(envelope("semgrep", [line]), "c1"),
        tool_message(envelope("gitleaks", [leak]), "c2"),
        tool_message(envelope("osv", [osv]), "c3"),
    ]

    reply = evals.ScriptedClient().complete(messages, [])

    assert reply.tool_calls == ()
    assert reply.total_tokens == 0
    assert json.loads(reply.text) == [
        {
            "scanner": "semgrep",
            "file": "app.py",
            "rule": "python.lang.security.audit.eval-detected",
            "line": 3,
        },
        {"scanner": "gitleaks", "file": "config.py", "rule": "github-pat", "line": 1},
        {
            "scanner": "osv",
            "file": "requirements.txt",
            "package": "pyyaml",
            "version": "5.3.1",
            "ecosystem": "PyPI",
            "advisories": ["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"],
        },
    ]


def test_scripted_client_ignores_failed_and_malformed_tool_results(evals):
    valid = {"file": "app.py", "rule": "r", "line": 3}
    osv_fields = {
        "file": "requirements.txt",
        "package": "p",
        "version": "1",
        "ecosystem": "PyPI",
    }
    messages = [
        Message(role="user", content=envelope("semgrep", [valid])),
        tool_message("error: osv found no lockfile under that path", "c1"),
        tool_message("not json", "c2"),
        tool_message(json.dumps({"scanner": "semgrep", "findings": "nope"}), "c3"),
        tool_message(json.dumps({"scanner": "semgrep", "findings": 5}), "c4"),
        tool_message(json.dumps({"scanner": ["semgrep"], "findings": [valid]}), "c5"),
        tool_message(envelope("semgrep", [{"file": "app.py", "rule": "r"}]), "c6"),
        tool_message(envelope("semgrep", [{"file": "app.py", "rule": "r", "line": 0}]), "c7"),
        tool_message(envelope("unknown", [valid]), "c8"),
        tool_message(json.dumps({"scanner": "semgrep", "findings": [valid]}), "c9"),
        tool_message("NaN", "c10"),
        tool_message("[" * 10_000 + "]" * 10_000, "c11"),
        tool_message(envelope("semgrep", [valid, "not a finding"]), "c12"),
        tool_message(envelope("osv", [{**osv_fields, "advisories": "GHSA-aaaa-bbbb-cccc"}]), "c13"),
        tool_message(
            envelope("osv", [{**osv_fields, "advisories": ["GHSA-aaaa-bbbb-cccc", 5]}]), "c14"
        ),
        tool_message(envelope("osv", [{**osv_fields, "advisories": [""]}]), "c15"),
    ]

    reply = evals.ScriptedClient().complete(messages, [])

    assert json.loads(reply.text) == [
        {"scanner": "semgrep", "file": "app.py", "rule": "r", "line": 3},
        {"scanner": "semgrep", "file": "app.py", "rule": "r", "line": 3},
    ]


def test_scripted_client_reports_only_what_the_tools_returned(evals):
    label = json.loads(
        (BENCHMARK / "cases" / "w4-001" / "expected.json").read_text(encoding="utf-8")
    )
    expected_identity = label["vulnerabilities"][0]["accepted_findings"][0]
    reported = {"file": "other.py", "rule": "synthetic-rule", "line": 9}
    messages = [
        Message(role="user", content="Scan the repository."),
        tool_message("error: tool 'run_semgrep' is not available", "c1"),
        tool_message(envelope("semgrep", [reported]), "c2"),
    ]

    reply = evals.ScriptedClient().complete(messages, [])

    items = json.loads(reply.text)
    assert items == [{"scanner": "semgrep", **reported}]
    assert expected_identity not in items


# --- The evaluation check -----------------------------------------------------------------


def test_the_benchmark_passes_with_perfect_scanner_output(evals, grader, lab, tmp_path):
    runner = LabelRunner(lab, frozen_labels())
    seen: list[tuple[Path, list[str]]] = []

    @contextmanager
    def record_open(root):
        seen.append((root, sorted(path.name for path in root.iterdir())))
        with open_scan_tools(root, runner) as tools:
            yield tools

    trace_dir = tmp_path / "traces"
    grade = evals.evaluate(
        runner,
        fixture_script=lab,
        grader=grader,
        trace_dir=trace_dir,
        open_tools=record_open,
    )

    assert grade == grader.ProfileGrade(
        profile_id="scripted",
        outcome=grader.PASS,
        recall=Fraction(1),
        false_alarm_rate=Fraction(0),
        credited=38,
        planted=38,
        clean_reported=0,
        clean_total=15,
        extra=0,
        repeated=0,
        reasons=(),
    )
    assert evals.exit_code(grade) == 0
    assert len(seen) == 50
    assert len({root for root, _ in seen}) == 50
    assert all(root.parent == lab.FIXTURES for root, _ in seen)
    assert all("expected.json" not in names and "manifest.json" not in names for _, names in seen)
    assert all(not root.exists() for root, _ in seen)
    traces = sorted(trace_dir.glob("*.jsonl"))
    assert len(traces) == 50
    for path in traces:
        events = list(read_trace(path))
        decisions = [event for event in events if event.kind == "decision"]
        assert len(decisions) == 1 and decisions[0].payload["outcome"] == "finished"
        calls = [event.payload for event in events if event.kind == "tool_call"]
        assert [call["name"] for call in calls] == list(SCAN_TOOL_NAMES)
        assert all(json.loads(call["arguments"]) == {"path": "."} for call in calls)


def test_a_silent_profile_fails_the_recall_threshold(evals, grader, lab, tmp_path):
    runner = SilentRunner(lab, frozen_labels())

    grade = evals.evaluate(runner, fixture_script=lab, grader=grader, trace_dir=tmp_path / "traces")

    assert grade.outcome == grader.FAIL
    assert grade.recall == Fraction(0)
    assert grade.false_alarm_rate == Fraction(0)
    assert grade.credited == 0 and grade.planted == 38
    assert grade.clean_reported == 0 and grade.clean_total == 15
    assert evals.exit_code(grade) == 1


def test_two_clean_control_alerts_fail_the_false_alarm_threshold(evals, grader, lab, tmp_path):
    runner = NoisyRunner(lab, frozen_labels())

    grade = evals.evaluate(runner, fixture_script=lab, grader=grader, trace_dir=tmp_path / "traces")

    assert grade.outcome == grader.FAIL
    assert grade.recall == Fraction(1)
    assert grade.false_alarm_rate == Fraction(2, 15)
    assert grade.clean_reported == 2 and grade.clean_total == 15
    assert evals.exit_code(grade) == 1


def test_disabling_a_required_tool_fails_the_check(evals, grader, lab, tmp_path):
    runner = LabelRunner(lab, frozen_labels())

    @contextmanager
    def without_semgrep(root):
        with open_scan_tools(root, runner) as tools:
            yield [tool for tool in tools if tool.spec.name != "run_semgrep"]

    grade = evals.evaluate(
        runner,
        fixture_script=lab,
        grader=grader,
        trace_dir=tmp_path / "traces",
        open_tools=without_semgrep,
    )

    assert grade.outcome == grader.INVALID
    assert grade.recall is None and grade.false_alarm_rate is None
    assert grade.credited == grade.planted == 0
    assert grade.reasons[0] == f"{grader.NOT_OFFERED}: w4-001"
    assert f"{grader.NOT_OFFERED}: w4-007" in grade.reasons
    assert all(reason.startswith(f"{grader.NOT_OFFERED}: ") for reason in grade.reasons)
    assert evals.exit_code(grade) == 1


def test_a_manifest_case_cannot_read_labels_outside_the_benchmark(evals, grader, lab, tmp_path):
    benchmark = tmp_path / "benchmark"
    outside = benchmark / "outside"
    outside.mkdir(parents=True)
    label = {
        "case_id": "outside",
        "kind": "clean",
        "required_scans": [{"tool": "run_semgrep", "path": "."}],
        "vulnerabilities": [],
    }
    (outside / "expected.json").write_text(json.dumps(label), encoding="utf-8")
    manifest = {
        "cases": ["../outside"],
        "targets": {"recall_min": 0.80, "false_alarm_max": 0.10},
    }
    (benchmark / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    loaded, labels = evals.load_benchmark(benchmark)

    assert loaded["cases"] == ["../outside"]
    assert labels == {}
    grade = evals.evaluate(
        LabelRunner(lab, frozen_labels()),
        fixture_script=lab,
        grader=grader,
        trace_dir=tmp_path / "traces",
        benchmark=benchmark,
    )
    assert grade.outcome == grader.INVALID
    assert grade.reasons == (f"{grader.INVALID_LABEL}: ../outside",)
    assert evals.exit_code(grade) == 1


def test_a_malformed_manifest_is_invalid_not_a_crash(evals, grader, lab, tmp_path):
    benchmark = tmp_path / "broken"
    benchmark.mkdir()
    (benchmark / "manifest.json").write_text("{not json", encoding="utf-8")

    manifest, labels = evals.load_benchmark(benchmark)

    assert manifest is None and labels == {}
    grade = evals.evaluate(
        LabelRunner(lab, frozen_labels()),
        fixture_script=lab,
        grader=grader,
        trace_dir=tmp_path / "traces",
        benchmark=benchmark,
    )
    assert grade.outcome == grader.INVALID
    assert grade.reasons == (grader.INVALID_MANIFEST,)
    assert evals.exit_code(grade) == 1


def test_load_modules_returns_the_fixture_script_and_the_grader(evals):
    fixture_script, grader = evals.load_modules()

    assert fixture_script.case_ids()[0] == "w4-001"
    assert grader.PASS == "PASS"


def test_load_modules_inserts_the_checkout_root_at_the_front_of_sys_path(evals, monkeypatch):
    root = str(evals.ROOT)
    monkeypatch.setattr(evals.sys, "path", [entry for entry in evals.sys.path if entry != root])

    fixture_script, grader = evals.load_modules()

    assert evals.sys.path[0] == root
    assert fixture_script.case_ids()[0] == "w4-001"
    assert grader.PASS == "PASS"


def test_load_benchmark_skips_malformed_and_unsafe_manifests_and_labels(evals, tmp_path):
    benchmark = tmp_path / "benchmark"
    case_dir = benchmark / "cases" / "w4-001"
    copy_label("w4-001", case_dir)

    write_manifest(benchmark, ["not", "a", "mapping"])
    assert evals.load_benchmark(benchmark) == (["not", "a", "mapping"], {})

    write_manifest(benchmark, {"cases": 5})
    assert evals.load_benchmark(benchmark) == ({"cases": 5}, {})

    write_manifest(benchmark, {"cases": [1, ["w4-001"], "w4-001"]})
    manifest, labels = evals.load_benchmark(benchmark)
    assert manifest["cases"] == [1, ["w4-001"], "w4-001"]
    assert list(labels) == ["w4-001"]

    (case_dir / "expected.json").write_text("{bad", encoding="utf-8")
    write_manifest(benchmark, {"cases": ["w4-001"]})
    assert evals.load_benchmark(benchmark)[1] == {}

    (case_dir / "expected.json").unlink()
    assert evals.load_benchmark(benchmark)[1] == {}


def test_load_benchmark_reports_a_missing_manifest_as_none(evals, tmp_path):
    assert evals.load_benchmark(tmp_path / "missing") == (None, {})


def test_load_benchmark_does_not_read_a_symlinked_label(evals, tmp_path):
    benchmark = tmp_path / "benchmark"
    case_dir = benchmark / "cases" / "w4-001"
    case_dir.mkdir(parents=True)
    outside = tmp_path / "outside.json"
    outside.write_text(
        (BENCHMARK / "cases" / "w4-001" / "expected.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (case_dir / "expected.json").symlink_to(outside)
    write_manifest(benchmark, {"cases": ["w4-001"]})

    assert evals.load_benchmark(benchmark)[1] == {}


def test_load_benchmark_does_not_read_a_label_through_a_symlinked_case_directory(evals, tmp_path):
    benchmark = tmp_path / "benchmark"
    cases = benchmark / "cases"
    cases.mkdir(parents=True)
    outside = tmp_path / "outside"
    copy_label("w4-001", outside)
    (cases / "w4-001").symlink_to(outside)
    write_manifest(benchmark, {"cases": ["w4-001"]})

    assert evals.load_benchmark(benchmark)[1] == {}


def test_evaluate_runs_only_cases_with_a_label_and_a_fixture(evals, grader, lab, tmp_path):
    benchmark = tmp_path / "benchmark"
    copy_label("w4-001", benchmark / "cases" / "w4-001")
    write_manifest(benchmark, {"cases": ["w4-001", "w4-002"], "targets": TARGETS})
    runner = LabelRunner(lab, frozen_labels())
    opened: list[Path] = []

    @contextmanager
    def recording_open(root):
        opened.append(root)
        with open_scan_tools(root, runner) as tools:
            yield tools

    grade = evals.evaluate(
        runner,
        fixture_script=lab,
        grader=grader,
        trace_dir=tmp_path / "traces",
        benchmark=benchmark,
        open_tools=recording_open,
    )

    assert len(opened) == 1
    assert grade.outcome == grader.INVALID
    assert grade.reasons == (f"{grader.INVALID_LABEL}: w4-002",)


def test_evaluate_does_not_run_a_case_the_fixture_script_does_not_know(
    evals, grader, lab, tmp_path
):
    benchmark = tmp_path / "benchmark"
    copy_label("w4-001", benchmark / "cases" / "w4-001")
    unknown = json.loads(
        (BENCHMARK / "cases" / "w4-001" / "expected.json").read_text(encoding="utf-8")
    )
    (benchmark / "cases" / "w4-999").mkdir(parents=True)
    (benchmark / "cases" / "w4-999" / "expected.json").write_text(
        json.dumps({**unknown, "case_id": "w4-999"}), encoding="utf-8"
    )
    write_manifest(benchmark, {"cases": ["w4-001", "w4-999"], "targets": TARGETS})
    runner = LabelRunner(lab, frozen_labels())
    opened: list[Path] = []

    @contextmanager
    def recording_open(root):
        opened.append(root)
        with open_scan_tools(root, runner) as tools:
            yield tools

    grade = evals.evaluate(
        runner,
        fixture_script=lab,
        grader=grader,
        trace_dir=tmp_path / "traces",
        benchmark=benchmark,
        open_tools=recording_open,
    )

    assert len(opened) == 1
    assert grade.outcome == grader.INVALID
    assert grade.reasons[0] == f"{grader.MISSING_CASE}: w4-999"


@pytest.mark.parametrize(
    "manifest",
    [
        ["not", "a", "mapping"],
        {"cases": 5, "targets": TARGETS},
        {"cases": [["w4-001"]], "targets": TARGETS},
    ],
)
def test_evaluate_reports_a_malformed_manifest_as_invalid(evals, grader, lab, tmp_path, manifest):
    benchmark = tmp_path / "benchmark"
    benchmark.mkdir()
    write_manifest(benchmark, manifest)

    grade = evals.evaluate(
        LabelRunner(lab, frozen_labels()),
        fixture_script=lab,
        grader=grader,
        trace_dir=tmp_path / "traces",
        benchmark=benchmark,
    )

    assert grade.outcome == grader.INVALID
    assert grade.reasons == (grader.INVALID_MANIFEST,)
    assert evals.exit_code(grade) == 1


def test_format_grade_prints_the_outcome_rates_and_every_reason(evals, grader):
    invalid = profile_grade(
        grader,
        grader.INVALID,
        "required tool not offered: w4-007",
        "incomplete required scan: w4-001",
    )
    passing = profile_grade(grader, grader.PASS)

    assert evals.format_grade(invalid) == (
        "profile=scripted outcome=INVALID reasons=2\n"
        "reason: required tool not offered: w4-007\n"
        "reason: incomplete required scan: w4-001"
    )
    assert evals.format_grade(passing) == (
        "profile=scripted outcome=PASS recall=1 false_alarm=0 credited=38 planted=38 "
        "clean_reported=0 clean_total=15 extra=0 repeated=0"
    )


def test_main_exits_zero_only_for_a_passing_grade(evals, grader, monkeypatch, capsys, tmp_path):
    for outcome, expected in ((grader.PASS, 0), (grader.FAIL, 1), (grader.INVALID, 1)):
        reasons = (f"{grader.NOT_OFFERED}: w4-007",) if outcome == grader.INVALID else ()
        grade = profile_grade(grader, outcome, *reasons)
        monkeypatch.setattr(evals, "evaluate", lambda *args, grade=grade, **kwargs: grade)
        assert evals.main(["--trace-dir", str(tmp_path)]) == expected
        output = capsys.readouterr().out
        assert f"outcome={outcome}" in output
        if outcome == grader.INVALID:
            assert "reason: required tool not offered: w4-007" in output
        else:
            assert "recall=1 false_alarm=0 credited=38 planted=38" in output


def test_main_uses_a_temporary_trace_directory_by_default(evals, grader, monkeypatch):
    seen = {}

    def fake_evaluate(runner, **kwargs):
        seen["trace_dir"] = kwargs["trace_dir"]
        seen["existed"] = kwargs["trace_dir"].is_dir()
        return profile_grade(grader, grader.PASS)

    monkeypatch.setattr(evals, "evaluate", fake_evaluate)

    assert evals.main([]) == 0
    assert seen["existed"] is True
    assert not seen["trace_dir"].exists()
