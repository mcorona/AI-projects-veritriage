"""Deterministic CI evaluation of the frozen 50-case Week 4 benchmark (ADR-008).

Every case runs through the real agent loop, MCP scanner server, and sandbox with a scripted
client that calls each offered scan tool on the repository root and reports only what the tool
envelopes returned. It never reads the labels, so the answer key stays outside the agent's reach.
The profile is graded with `evals/graders/benchmark.py`: the check exits 0 only on PASS, and FAIL
or INVALID both fail it. The sandbox image must be built first (`make sandbox-build`).

    VERITRIAGE_SANDBOX_IMAGE=veritriage-sandbox:local uv run python scripts/week4_eval.py
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any

from veritriage.agent.loop import Budget, run_agent
from veritriage.agent.mcp_tools import open_scan_tools
from veritriage.agent.memory import finding_key
from veritriage.llm.client import Message, Reply, ToolCall, ToolSpec
from veritriage.mcp.server import SCAN_TOOLS
from veritriage.tools import Tool
from veritriage.tools.sandbox import Runner, SandboxRunner
from veritriage.trace import TraceWriter, read_trace

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "evals" / "cases" / "week4-benchmark"
SANDBOX_SCRIPT = ROOT / "sandbox" / "run.sh"
PROFILE_ID = "scripted"
OSV_SCANNER = SCAN_TOOLS["run_osv_scan"]["scanner"]
CASE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
BUDGET = Budget(max_steps=2, max_tokens=1)  # one scan turn and one answer turn; zero tokens
TASK = (
    "List every security finding that the scanners report in this repository. "
    "Reply with only a JSON array and no other text, not even code fences. "
    'Each semgrep or gitleaks item is an object {"scanner": "semgrep" or "gitleaks", '
    '"rule": <rule id>, "file": <path relative to the repository root>, '
    '"line": <line number>}. '
    'Each osv item is an object {"scanner": "osv", "file": <lockfile path relative to the '
    'repository root>, "package": <package name>, "version": <version>, '
    '"ecosystem": <ecosystem>, "advisories": [<advisory ids>]}. '
    "Include one item for each finding, and use no other keys."
)


# --- The scripted client ------------------------------------------------------------------


def _osv_item(scanner: str, finding: Mapping[str, Any]) -> dict[str, Any] | None:
    advisories = finding.get("advisories")
    if not isinstance(advisories, list):
        return None
    if not all(isinstance(advisory, str) and advisory for advisory in advisories):
        return None
    candidate = {
        "scanner": scanner,
        "file": finding.get("file"),
        "package": finding.get("package"),
        "version": finding.get("version"),
        "ecosystem": finding.get("ecosystem"),
        "advisories": sorted(set(advisories)),
    }
    return candidate if finding_key(scanner, candidate) is not None else None


def _line_item(scanner: str, finding: Mapping[str, Any]) -> dict[str, Any] | None:
    candidate = {
        "scanner": scanner,
        "file": finding.get("file"),
        "rule": finding.get("rule"),
        "line": finding.get("line"),
    }
    return candidate if finding_key(scanner, candidate) is not None else None


def _answer_item(scanner: str, finding: Any) -> dict[str, Any] | None:
    if not isinstance(finding, Mapping):
        return None
    if scanner == OSV_SCANNER:
        return _osv_item(scanner, finding)
    return _line_item(scanner, finding)


def _answer_items(content: str) -> list[dict[str, Any]]:
    """Project one tool message into canonical answer items; errors and malformed text give none."""
    try:
        report = json.loads(content)
    except (ValueError, RecursionError):
        return []
    if not isinstance(report, Mapping):
        return []
    scanner = report.get("scanner")
    findings = report.get("findings")
    if not isinstance(scanner, str) or not isinstance(findings, list):
        return []
    items: list[dict[str, Any]] = []
    for finding in findings:
        item = _answer_item(scanner, finding)
        if item is not None:
            items.append(item)
    return items


class ScriptedClient:
    """Deterministic stand-in for a model: scan the root with each offered tool, then report."""

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        if messages[-1].role == "user":
            calls = tuple(
                ToolCall(
                    id=f"scan-{spec.name}",
                    name=spec.name,
                    arguments=json.dumps({"path": "."}),
                )
                for spec in tools
                if spec.name in SCAN_TOOLS
            )
            return Reply(text="" if calls else "[]", tool_calls=calls, total_tokens=0)
        items: list[dict[str, Any]] = []
        for message in messages:
            if message.role == "tool":
                items.extend(_answer_items(message.content))
        return Reply(text=json.dumps(items), tool_calls=(), total_tokens=0)


# --- The benchmark run and grade ----------------------------------------------------------


def load_modules() -> tuple[Any, Any]:
    """Import the fixture generator and the grader from this checkout."""
    root = str(ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)
    from evals.graders import benchmark
    from scripts import week4_fixture

    return week4_fixture, benchmark


def _read_json(path: Path) -> tuple[bool, Any]:
    """Read one JSON file; missing, unreadable, or malformed files return (False, None)."""
    try:
        return True, json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, None


def _case_label(directory: Path, case_id: Any) -> tuple[str, Any] | None:
    """Return (case_id, label) for a safely named case, or None when it is not readable."""
    if not isinstance(case_id, str) or CASE_ID.fullmatch(case_id) is None:
        return None
    case_dir = directory / "cases" / case_id
    path = case_dir / "expected.json"
    if case_dir.is_symlink() or path.is_symlink():
        return None
    ok, label = _read_json(path)
    return (case_id, label) if ok else None


def _load_labels(directory: Path, cases: list[Any]) -> dict[str, Any]:
    labels: dict[str, Any] = {}
    for case_id in cases:
        loaded = _case_label(directory, case_id)
        if loaded is not None:
            labels[loaded[0]] = loaded[1]
    return labels


def load_benchmark(directory: Path = BENCHMARK) -> tuple[Any, dict[str, Any]]:
    """Load the frozen manifest and the labels of its safely named cases.

    A malformed manifest comes back as None so the grader reports INVALID_MANIFEST. A case ID
    outside the simple name alphabet is never joined into a path, and symlinked case directories
    or labels are skipped, so nothing outside `directory` is read.
    """
    ok, manifest = _read_json(directory / "manifest.json")
    if not ok:
        return None, {}
    cases = manifest.get("cases") if isinstance(manifest, Mapping) else None
    if not isinstance(cases, list):
        return manifest, {}
    return manifest, _load_labels(directory, cases)


def _runnable_cases(
    manifest: Any, labels: Mapping[str, Any], fixture_script: Any
) -> tuple[str, ...]:
    cases = manifest.get("cases") if isinstance(manifest, Mapping) else None
    if not isinstance(cases, list):
        return ()
    known = set(fixture_script.case_ids())
    return tuple(
        case_id
        for case_id in cases
        if isinstance(case_id, str) and case_id in labels and case_id in known
    )


def exercise_case(
    case_id: str,
    *,
    fixture_script: Any,
    grader: Any,
    open_tools: Callable[[Path], AbstractContextManager[list[Tool]]],
    trace_dir: Path,
) -> Any:
    """Run one case through the agent loop with the scripted client and return its CaseRun."""
    with fixture_script.fixture_root(case_id) as root:
        with open_tools(root) as tools:
            offered = tuple(tool.spec.name for tool in tools)
            with TraceWriter(trace_dir) as trace:
                result = run_agent(ScriptedClient(), tools, TASK, BUDGET, trace)
            events = tuple(read_trace(trace.path))
    return grader.CaseRun(
        case_id=case_id, answer=result.answer, events=events, offered_tools=offered
    )


def evaluate(
    runner: Runner,
    *,
    fixture_script: Any,
    grader: Any,
    trace_dir: Path,
    benchmark: Path = BENCHMARK,
    open_tools: Callable[[Path], AbstractContextManager[list[Tool]]] | None = None,
) -> Any:
    """Run every runnable frozen case through the scripted client and grade the profile."""
    manifest, labels = load_benchmark(benchmark)

    def default_open(root: Path) -> AbstractContextManager[list[Tool]]:
        return open_scan_tools(root, runner)

    session = default_open if open_tools is None else open_tools
    runs = [
        exercise_case(
            case_id,
            fixture_script=fixture_script,
            grader=grader,
            open_tools=session,
            trace_dir=trace_dir,
        )
        for case_id in _runnable_cases(manifest, labels, fixture_script)
    ]
    return grader.grade_profile(PROFILE_ID, manifest, labels, runs)


# --- The command line gate ----------------------------------------------------------------


def format_grade(grade: Any) -> str:
    """A short summary of one profile grade, with every reason on its own line."""
    if grade.outcome == "INVALID":
        lines = [f"profile={grade.profile_id} outcome={grade.outcome} reasons={len(grade.reasons)}"]
    else:
        lines = [
            f"profile={grade.profile_id} outcome={grade.outcome} "
            f"recall={grade.recall} false_alarm={grade.false_alarm_rate} "
            f"credited={grade.credited} planted={grade.planted} "
            f"clean_reported={grade.clean_reported} clean_total={grade.clean_total} "
            f"extra={grade.extra} repeated={grade.repeated}"
        ]
    lines.extend(f"reason: {reason}" for reason in grade.reasons)
    return "\n".join(lines)


def exit_code(grade: Any) -> int:
    """0 only for a PASS; FAIL and INVALID both block the merge."""
    return 0 if grade.outcome == "PASS" else 1


@contextmanager
def _trace_directory(path: Path | None) -> Iterator[Path]:
    if path is not None:
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="week4-eval-") as name:
        yield Path(name)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the frozen Week 4 benchmark through the sandbox scanners and the grader."
    )
    parser.add_argument(
        "--trace-dir",
        type=Path,
        default=None,
        help="keep the per-case traces in this directory (default: a temporary directory)",
    )
    args = parser.parse_args(argv)
    fixture_script, grader = load_modules()
    with _trace_directory(args.trace_dir) as trace_dir:
        grade = evaluate(
            SandboxRunner(SANDBOX_SCRIPT),
            fixture_script=fixture_script,
            grader=grader,
            trace_dir=trace_dir,
        )
    print(format_grade(grade))
    return exit_code(grade)


if __name__ == "__main__":
    raise SystemExit(main())
