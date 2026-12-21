"""ADR-007 Week 3 measurement: tokens and hits with and without agent memory.

Each of three pairs generates the frozen synthetic fixture, then runs the agent loop twice on the
same root and a new per-pair memory store: without memory (`recall_findings` is not offered; the
recorder seeds the store), then with memory (`recall_findings` is offered and reads the seed).
Every run stores its trace, answer, and manifest under `evals/archive/<run-id>/`. This driver
calls the live `misaipower` profile on the synthetic fixture: confirm the run with the author first.

    uv run python scripts/week3_memory.py
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from veritriage.agent.loop import Budget, RunResult, run_agent
from veritriage.agent.mcp_tools import open_scan_tools
from veritriage.agent.memory import RunMemory
from veritriage.llm.client import ChatClient, ModelError
from veritriage.llm.openai_compat import OpenAICompatClient
from veritriage.llm.profiles import load_profiles, resolve
from veritriage.tools.sandbox import Runner, SandboxRunner
from veritriage.trace import TraceEvent, TraceWriter, read_trace

ROOT = Path(__file__).resolve().parents[1]
LABELS = ROOT / "evals" / "cases" / "week3-memory" / "expected.json"
ARCHIVE = ROOT / "evals" / "archive"
MEMORY_STATE = ROOT / ".veritriage" / "memory"
FIXTURE_SCRIPT = ROOT / "scripts" / "week3_fixture.py"
GRADER = ROOT / "evals" / "graders" / "memory_hits.py"
SANDBOX_SCRIPT = ROOT / "sandbox" / "run.sh"
DOCKERFILE = ROOT / "sandbox" / "Dockerfile"
SANDBOX_IMAGE = "veritriage-sandbox:local"
PROFILE_NAME = "misaipower"
PAIRS = 3
WITHOUT_MEMORY = "without_memory"
WITH_MEMORY = "with_memory"
CONDITIONS = (WITHOUT_MEMORY, WITH_MEMORY)
BUDGET = Budget(max_steps=12, max_tokens=60_000)
MAX_ERROR_CHARS = 300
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
_PIN = re.compile(
    r"^ARG (SEMGREP_VERSION|GITLEAKS_VERSION|OSV_SCANNER_VERSION|RULES_COMMIT)=(\S+)$",
    re.MULTILINE,
)
_PIN_NAMES = {
    "SEMGREP_VERSION": "semgrep",
    "GITLEAKS_VERSION": "gitleaks",
    "OSV_SCANNER_VERSION": "osv-scanner",
    "RULES_COMMIT": "rules_commit",
}


def load_module(path: Path) -> Any:
    """Load a script or grader by path; `scripts/` and `evals/` are not packages."""
    spec = importlib.util.spec_from_file_location(path.stem, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module here
    spec.loader.exec_module(module)
    return module


def _git(root: Path, *args: str) -> str:
    command = ["git", "-C", str(root), *args]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise ValueError(f"git {args[0]} failed")
    return done.stdout


def code_commit(root: Path) -> dict[str, Any]:
    """The checked-out commit, and whether tracked files have uncommitted changes."""
    commit = _git(root, "rev-parse", "HEAD").strip()
    status = _git(root, "status", "--porcelain", "--untracked-files=no")
    return {"commit": commit, "dirty": bool(status.strip())}


def scanner_versions(dockerfile: Path, image: str) -> dict[str, str]:
    """The scanner pins in the sandbox Dockerfile, and the image name, for the manifest."""
    pins = dict(_PIN.findall(dockerfile.read_text(encoding="utf-8")))
    if set(pins) != set(_PIN_NAMES):
        raise ValueError("the sandbox Dockerfile must pin every scanner version")
    versions = {_PIN_NAMES[name]: pins[name] for name in _PIN_NAMES}
    return {**versions, "image": image}


def _execute_run(
    client: ChatClient,
    runner: Runner,
    root: Path,
    state_dir: Path,
    run_dir: Path,
    run_id: str,
    condition: str,
    budget: Budget,
) -> tuple[RunResult | None, Path, str | None]:
    """Run the loop once on `root`. A model error ends the run without a decision event."""
    memory = RunMemory(root, state_dir, run_id=run_id)
    trace_path = run_dir / f"{run_id}.jsonl"
    with open_scan_tools(root, runner, recorder=memory.record_scan) as scan_tools:
        if condition == WITH_MEMORY:
            tools = [*scan_tools, memory.recall_tool()]
        else:
            tools = list(scan_tools)
        try:
            with TraceWriter(run_dir, run_id=run_id) as trace:
                result = run_agent(client, tools, TASK, budget, trace)
                trace_path = trace.path
        except ModelError as exc:
            return None, trace_path, f"{type(exc).__name__}: {exc}"[:MAX_ERROR_CHARS]
    return result, trace_path, None


def _grade_fields(grade: Any | None) -> dict[str, Any]:
    """The graded counts for a manifest; an excluded run has no grade and all counts are zero."""
    if grade is None:
        return {
            "answer_valid": False,
            "hits": 0,
            "verified": 0,
            "memory_only": 0,
            "unsupported": 0,
            "false_positives": 0,
        }
    return {
        "answer_valid": grade.answer_valid,
        "hits": grade.hits,
        "verified": grade.verified,
        "memory_only": grade.memory_only,
        "unsupported": grade.unsupported,
        "false_positives": grade.false_positives,
    }


def _manifest(
    *,
    run_id: str,
    pair: int,
    condition: str,
    digest: str,
    budget: Budget,
    commit: Mapping[str, Any],
    scanners: Mapping[str, str],
    profile: Mapping[str, str],
    expected: int,
    result: RunResult | None,
    error: str | None,
    tokens: int | None,
    grade: Any | None,
) -> dict[str, Any]:
    excluded = tokens is None
    fields = _grade_fields(grade)
    return {
        "run_id": run_id,
        "pair": pair,
        "condition": condition,
        "commit": commit["commit"],
        "dirty": bool(commit["dirty"]),
        "fixture_sha256": digest,
        "prompt": TASK,
        "budget": {"max_steps": budget.max_steps, "max_tokens": budget.max_tokens},
        "profile": profile["profile"],
        "model": profile["model"],
        "scanners": dict(scanners),
        "outcome": "error" if excluded else result.outcome,
        "steps": None if excluded else result.steps,
        "tokens": tokens,
        "excluded": excluded,
        "error": error,
        "answer_valid": fields["answer_valid"],
        "expected": expected,
        "hits": fields["hits"],
        "hit_split": {
            "verified": fields["verified"],
            "memory_only": fields["memory_only"],
            "unsupported": fields["unsupported"],
        },
        "false_positives": fields["false_positives"],
        "trace": f"{run_id}.jsonl",
        "answer": "answer.txt",
    }


def _run_condition(
    *,
    client: ChatClient,
    runner: Runner,
    root: Path,
    state_dir: Path,
    archive: Path,
    pair: int,
    condition: str,
    digest: str,
    label_keys: Sequence[str],
    grader: Any,
    budget: Budget,
    commit: Mapping[str, Any],
    scanners: Mapping[str, str],
    profile: Mapping[str, str],
) -> dict[str, Any]:
    """Run one condition once, grade it from its trace, and store its three artifacts."""
    run_id = uuid.uuid4().hex
    run_dir = archive / run_id
    result, trace_path, error = _execute_run(
        client, runner, root, state_dir, run_dir, run_id, condition, budget
    )
    events: list[TraceEvent] = list(read_trace(trace_path))
    tokens = None if error is not None else grader.run_tokens(events)
    excluded = tokens is None
    grade = None if excluded else grader.grade_run(result.answer, events, label_keys)
    answer = result.answer if result is not None else ""
    (run_dir / "answer.txt").write_text(answer, encoding="utf-8")
    manifest = _manifest(
        run_id=run_id,
        pair=pair,
        condition=condition,
        digest=digest,
        budget=budget,
        commit=commit,
        scanners=scanners,
        profile=profile,
        expected=len(label_keys),
        result=result,
        error=error,
        tokens=tokens,
        grade=grade,
    )
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    (run_dir / "manifest.json").write_text(text, encoding="utf-8")
    return manifest


def run_pairs(
    *,
    client: ChatClient,
    runner: Runner,
    archive: Path,
    memory_state: Path,
    fixture: Any,
    grader: Any,
    labels: Mapping[str, Any],
    budget: Budget,
    commit: Mapping[str, Any],
    scanners: Mapping[str, str],
    profile: Mapping[str, str],
    pairs: int = PAIRS,
) -> list[dict[str, Any]]:
    """Run `pairs` independent pairs: without memory first, then with memory on the same root."""
    label_keys = list(grader.label_keys(labels))
    records: list[dict[str, Any]] = []
    for pair in range(1, pairs + 1):
        state_dir = memory_state / f"pair-{pair}"
        if state_dir.exists():
            raise ValueError("each pair needs a new memory state directory")
        with fixture.fixture_pair() as root:
            for condition in CONDITIONS:
                digest = fixture.verify_fixture(root)
                record = _run_condition(
                    client=client,
                    runner=runner,
                    root=root,
                    state_dir=state_dir,
                    archive=archive,
                    pair=pair,
                    condition=condition,
                    digest=digest,
                    label_keys=label_keys,
                    grader=grader,
                    budget=budget,
                    commit=commit,
                    scanners=scanners,
                    profile=profile,
                )
                records.append(record)
                if record["excluded"] and condition == WITHOUT_MEMORY:
                    break  # the with-memory run would read an empty store
    return records


def _is_complete(pair: Mapping[str, Mapping[str, Any]]) -> bool:
    """A pair counts only when both conditions ran and neither run is excluded."""
    if set(pair) != set(CONDITIONS):
        return False
    return not any(record["excluded"] for record in pair.values())


def summarize(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Totals over complete pairs, and whether the preregistered hypothesis is met."""
    by_pair: dict[int, dict[str, Mapping[str, Any]]] = {}
    for record in records:
        by_pair.setdefault(record["pair"], {})[record["condition"]] = record
    complete = [pair for pair in by_pair.values() if _is_complete(pair)]
    totals: dict[str, dict[str, Any]] = {}
    for condition in CONDITIONS:
        rows = [pair[condition] for pair in complete]
        totals[condition] = {
            "tokens": sum(r["tokens"] for r in rows),
            "hits": sum(r["hits"] for r in rows),
            "hit_split": {
                name: sum(r["hit_split"][name] for r in rows)
                for name in ("verified", "memory_only", "unsupported")
            },
        }
    without, with_memory = totals[WITHOUT_MEMORY], totals[WITH_MEMORY]
    return {
        "pairs_complete": len(complete),
        "excluded_runs": sorted(r["run_id"] for r in records if r["excluded"]),
        WITHOUT_MEMORY: without,
        WITH_MEMORY: with_memory,
        "hypothesis_met": bool(complete)
        and with_memory["tokens"] < without["tokens"]
        and with_memory["hits"] >= without["hits"],
    }


def format_summary(summary: Mapping[str, Any]) -> str:
    """The summary as plain text lines, for the console and the journal."""
    excluded = ", ".join(summary["excluded_runs"]) or "none"
    lines = [
        f"pairs complete: {summary['pairs_complete']}",
        f"excluded runs: {excluded}",
    ]
    for condition in CONDITIONS:
        totals = summary[condition]
        split = totals["hit_split"]
        lines.append(
            f"{condition}: tokens={totals['tokens']} hits={totals['hits']} "
            f"(verified={split['verified']} memory_only={split['memory_only']} "
            f"unsupported={split['unsupported']})"
        )
    lines.append(f"hypothesis met: {'yes' if summary['hypothesis_met'] else 'no'}")
    return "\n".join(lines)


def main() -> None:
    profile = resolve(load_profiles()[PROFILE_NAME], synthetic_target=True)
    records = run_pairs(
        client=OpenAICompatClient(profile),
        runner=SandboxRunner(SANDBOX_SCRIPT),
        archive=ARCHIVE,
        memory_state=MEMORY_STATE,
        fixture=load_module(FIXTURE_SCRIPT),
        grader=load_module(GRADER),
        labels=json.loads(LABELS.read_text(encoding="utf-8")),
        budget=BUDGET,
        commit=code_commit(ROOT),
        scanners=scanner_versions(DOCKERFILE, SANDBOX_IMAGE),
        profile={"profile": PROFILE_NAME, "model": profile.model},
    )
    print(format_summary(summarize(records)))


if __name__ == "__main__":
    main()
