"""Offline regression pilot on two files of the frozen Week 3 fixture (ADR-008)."""

import json
from pathlib import Path

import pytest

from veritriage.agent.loop import Budget, run_agent
from veritriage.agent.mcp_tools import open_scan_tools
from veritriage.llm.client import Reply, ToolCall
from veritriage.tools.sandbox import SandboxRunner
from veritriage.trace import TraceWriter, read_trace

ROOT = Path(__file__).resolve().parents[2]
LABELS = ROOT / "evals" / "cases" / "week3-memory" / "expected.json"


@pytest.fixture
def pilot(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from evals.graders import memory_hits
    from scripts import week3_fixture

    return memory_hits, week3_fixture


class ScriptedClient:
    """Ask for one scan and project its response, without consulting the expected labels."""

    def __init__(self, path):
        self.call = ToolCall(id="scan", name="run_semgrep", arguments=json.dumps({"path": path}))

    def complete(self, messages, tools):
        last = messages[-1]
        if last.role == "user":
            return Reply(text="", tool_calls=(self.call,), total_tokens=0)
        assert last.role == "tool" and last.tool_call_id == self.call.id
        if last.content.startswith("error:"):
            return Reply(text="[]", tool_calls=(), total_tokens=0)
        report = json.loads(last.content)
        items = [
            {
                "scanner": report["scanner"],
                "file": row["file"],
                "line": row["line"],
                "rule": row["rule"],
            }
            for row in report["findings"]
        ]
        return Reply(text=json.dumps(items), tool_calls=(), total_tokens=0)


def exercise(path, tools, tmp_path):
    with TraceWriter(tmp_path) as trace:
        result = run_agent(ScriptedClient(path), tools, "Scan the file.", Budget(2, 100), trace)
    assert result.outcome == "finished"
    return result.answer, list(read_trace(trace.path))


def check_scan(path, events):
    [call] = [e.payload for e in events if e.kind == "tool_call"]
    [scan] = [e.payload for e in events if e.kind == "tool_result"]
    [decision] = [e.payload for e in events if e.kind == "decision"]
    assert decision["outcome"] == "finished"
    assert call["name"] == scan["name"] == "run_semgrep"
    assert json.loads(call["arguments"]) == {"path": path}
    assert call["id"] == scan["id"]
    assert scan["ok"] is True, "required scan failed"
    report = json.loads(scan["output"])
    assert report["scanner"] == "semgrep" and report["path"] == path
    assert type(report["total"]) is int and type(report["returned"]) is int
    assert isinstance(report["findings"], list)
    assert report["total"] == report["returned"] == len(report["findings"])
    assert len(scan["evidence"]) == report["total"]
    return scan["evidence"]


def check_case(grader, path, answer, events):
    evidence = check_scan(path, events)
    labels = json.loads(LABELS.read_text(encoding="utf-8"))
    expected = [f for f in labels["findings"] if f["file"] == path and f["scanner"] == "semgrep"]
    assert bool(expected) == (path == "app.py")
    assert (path in labels["clean_files"]) == (path == "clean.py")
    keys = grader.label_keys({"findings": expected})
    assert sorted(evidence) == sorted(keys)
    grade = grader.grade_run(answer, events, keys)
    assert grade.answer_valid and grade.false_positives == 0
    assert grade.verified == grade.hits == len(keys)


@pytest.mark.sandbox
@pytest.mark.parametrize("path", ["app.py", "clean.py"])
def test_semgrep_matches_the_frozen_file_labels(pilot, path, tmp_path):
    grader, fixture = pilot
    with fixture.fixture_pair() as root:
        with open_scan_tools(root, SandboxRunner(ROOT / "sandbox" / "run.sh")) as tools:
            answer, events = exercise(path, tools, tmp_path)
    check_case(grader, path, answer, events)


@pytest.mark.parametrize("path", ["app.py", "clean.py"])
def test_correct_answer_cannot_replace_a_missing_scanner(pilot, path, tmp_path):
    grader, _ = pilot
    _, events = exercise(path, [], tmp_path)
    [scan] = [e.payload for e in events if e.kind == "tool_result"]
    assert scan["ok"] is False and "not available" in scan["output"]
    labels = json.loads(LABELS.read_text(encoding="utf-8"))
    guessed = [f for f in labels["findings"] if f["file"] == path]
    answer = json.dumps(guessed)
    keys = grader.label_keys({"findings": guessed})
    grade = grader.grade_run(answer, events, keys)
    assert grade.answer_valid and grade.hits == grade.unsupported == len(keys)
    assert grade.verified == 0
    with pytest.raises(AssertionError, match="required scan failed"):
        check_case(grader, path, answer, events)
