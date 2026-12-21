"""ADR-007 Decision 6: the measurement driver, with a scripted model and a scripted sandbox."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import types
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from veritriage.agent.loop import Budget
from veritriage.llm.client import Message, ModelError, Reply, ToolCall, ToolSpec
from veritriage.tools.sandbox import Outcome

ROOT = Path(__file__).resolve().parents[1]
LABELS = ROOT / "evals" / "cases" / "week3-memory" / "expected.json"
DOCKERFILE = ROOT / "sandbox" / "Dockerfile"
MANIFEST_KEYS = {
    "run_id",
    "pair",
    "condition",
    "commit",
    "dirty",
    "fixture_sha256",
    "prompt",
    "budget",
    "profile",
    "model",
    "scanners",
    "outcome",
    "steps",
    "tokens",
    "excluded",
    "error",
    "answer_valid",
    "expected",
    "hits",
    "hit_split",
    "false_positives",
    "trace",
    "answer",
}
SCAN_TOOL_NAMES = [
    "run_gitleaks",
    "run_semgrep",
    "run_osv_scan",
    "get_scan_capabilities",
    "read_finding",
]


def load(name: str, path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # the grader's dataclass resolves its module here
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def driver(pytestconfig):
    return load("week3_memory", pytestconfig.rootpath / "scripts" / "week3_memory.py")


@pytest.fixture(scope="module")
def grader(pytestconfig):
    return load("memory_hits", pytestconfig.rootpath / "evals" / "graders" / "memory_hits.py")


@pytest.fixture(scope="module")
def fixture_script(pytestconfig):
    return load("week3_fixture", pytestconfig.rootpath / "scripts" / "week3_fixture.py")


@pytest.fixture
def lab(driver, grader, fixture_script, tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    monkeypatch.setattr(fixture_script, "FIXTURES", fixtures)
    return types.SimpleNamespace(
        driver=driver,
        grader=grader,
        fixture=fixture_script,
        labels=json.loads(LABELS.read_text(encoding="utf-8")),
        archive=tmp_path / "archive",
        memory=tmp_path / "memory",
        tmp_path=tmp_path,
    )


class Model:
    """A scripted model: each call returns the next reply, or raises the next error."""

    def __init__(self, script: Sequence[Reply | Exception]) -> None:
        self._script = list(script)
        self.offered: list[list[str]] = []

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        self.offered.append([tool.name for tool in tools])
        item = self._script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def scan_reply(name: str, tokens: int, call_id: str) -> Reply:
    call = ToolCall(id=call_id, name=name, arguments='{"path": "."}')
    return Reply(text="", tool_calls=(call,), total_tokens=tokens)


def recall_reply(tokens: int) -> Reply:
    call = ToolCall(id="recall-1", name="recall_findings", arguments="{}")
    return Reply(text="", tool_calls=(call,), total_tokens=tokens)


def final_reply(text: str, tokens: int) -> Reply:
    return Reply(text=text, tool_calls=(), total_tokens=tokens)


def without_replies(answer: str, tokens: int = 30) -> list[Reply]:
    return [
        scan_reply("run_gitleaks", tokens, "gitleaks-1"),
        scan_reply("run_semgrep", tokens, "semgrep-1"),
        scan_reply("run_osv_scan", tokens, "osv-1"),
        final_reply(answer, tokens),
    ]


def with_replies(answer: str, tokens: int = 20) -> list[Reply]:
    return [recall_reply(tokens), final_reply(answer, tokens)]


def semgrep_result(rule: str, path: str, line: int) -> dict[str, Any]:
    return {
        "check_id": rule,
        "path": path,
        "start": {"line": line, "col": 1, "offset": 0},
        "end": {"line": line, "col": 2, "offset": 1},
        "extra": {"message": "Finding.", "severity": "ERROR", "lines": "SENTINEL", "metadata": {}},
    }


SEMGREP_REPORT = json.dumps(
    {
        "version": "1.189.0",
        "results": [
            semgrep_result("python.lang.security.audit.eval-detected", "/workspace/app.py", 3),
            semgrep_result("generic.secrets.gitleaks.generic-api-key", "/workspace/config.py", 1),
            semgrep_result("generic.secrets.gitleaks.github-pat", "/workspace/config.py", 1),
        ],
        "errors": [],
    }
)
GITLEAKS_REPORT = json.dumps(
    [
        {
            "RuleID": "github-pat",
            "Description": "GitHub Personal Access Token",
            "StartLine": 1,
            "EndLine": 1,
            "File": "/workspace/config.py",
            "Match": "REDACTED",
            "Secret": "REDACTED",
            "Entropy": 4.3,
            "Fingerprint": "config.py:github-pat:1",
        }
    ]
)
OSV_REPORT = json.dumps(
    {
        "results": [
            {
                "source": {"path": "/workspace/requirements.txt", "type": "lockfile"},
                "packages": [
                    {
                        "package": {
                            "name": "pyyaml",
                            "version": "5.3.1",
                            "ecosystem": "PyPI",
                            "purl": "pkg:pypi/pyyaml@5.3.1",
                        },
                        "vulnerabilities": [
                            {"id": advisory, "aliases": [], "summary": "Advisory."}
                            for advisory in ("GHSA-8q59-q68h-6hv4", "PYSEC-2021-142")
                        ],
                        "groups": [
                            {
                                "ids": ["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"],
                                "aliases": ["CVE-2020-14343"],
                                "max_severity": "9.8",
                            }
                        ],
                    }
                ],
            }
        ],
        "experimental_config": {"licenses": {"summary": False, "allowlist": None}},
    }
)
RAW_REPORTS = {"gitleaks": GITLEAKS_REPORT, "semgrep": SEMGREP_REPORT, "osv-scanner": OSV_REPORT}


class Sandbox:
    """Stands in for the sandbox: each scanner command gets its canned raw report."""

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome:
        return Outcome(0, RAW_REPORTS[argv[0]], "")


def answer_text(labels: dict[str, Any]) -> str:
    return json.dumps(labels["findings"])


def run(lab, model: Model, pairs: int = 3) -> list[dict[str, Any]]:
    return lab.driver.run_pairs(
        client=model,
        runner=Sandbox(),
        archive=lab.archive,
        memory_state=lab.memory,
        fixture=lab.fixture,
        grader=lab.grader,
        labels=lab.labels,
        budget=Budget(max_steps=10, max_tokens=10_000),
        commit={"commit": "abc123", "dirty": False},
        scanners={
            "semgrep": "1.189.0",
            "gitleaks": "8.30.1",
            "osv-scanner": "2.7.1",
            "rules_commit": "bcee624",
            "image": "veritriage-sandbox:local",
        },
        profile={"profile": "misaipower", "model": "test-model"},
        pairs=pairs,
    )


def full_script(labels: dict[str, Any], pairs: int = 3) -> list[Reply]:
    answer = answer_text(labels)
    script: list[Reply] = []
    for _ in range(pairs):
        script.extend(without_replies(answer))
        script.extend(with_replies(answer))
    return script


# --- The task prompt -----------------------------------------------------------------------------


def test_task_prompt_asks_for_strict_json_without_naming_tools(lab):
    task = lab.driver.TASK

    for name in [*SCAN_TOOL_NAMES, "recall_findings"]:
        assert name not in task
    assert "JSON array" in task
    assert "no other text" in task
    assert "code fence" in task
    for field in ("scanner", "rule", "file", "line", "package", "version", "ecosystem"):
        assert f'"{field}"' in task
    assert '"advisories"' in task
    assert "osv" in task and "semgrep" in task and "gitleaks" in task


# --- Running pairs -------------------------------------------------------------------------------


def test_run_pairs_runs_three_pairs_with_and_without_memory(lab):
    model = Model(full_script(lab.labels))

    records = run(lab, model)

    assert [(r["pair"], r["condition"]) for r in records] == [
        (pair, condition) for pair in (1, 2, 3) for condition in ("without_memory", "with_memory")
    ]
    assert len({r["run_id"] for r in records}) == 6
    without = [r for r in records if r["condition"] == "without_memory"]
    with_memory = [r for r in records if r["condition"] == "with_memory"]
    for record in without:
        assert record["outcome"] == "finished"
        assert record["steps"] == 4
        assert record["tokens"] == 120
        assert record["hits"] == 5
        assert record["hit_split"] == {"verified": 5, "memory_only": 0, "unsupported": 0}
        assert record["false_positives"] == 0
        assert record["answer_valid"] is True
        assert record["excluded"] is False
        assert record["error"] is None
    for record in with_memory:
        assert record["steps"] == 2
        assert record["tokens"] == 40
        assert record["hits"] == 5
        # The with-memory run recalled the findings without rescanning them.
        assert record["hit_split"] == {"verified": 0, "memory_only": 5, "unsupported": 0}
    # The offered tools are the only difference besides state: five scan tools, plus recall.
    assert len(model.offered) == 18
    for start in (0, 6, 12):
        assert all(offered == SCAN_TOOL_NAMES for offered in model.offered[start : start + 4])
        assert all(
            offered == [*SCAN_TOOL_NAMES, "recall_findings"]
            for offered in model.offered[start + 4 : start + 6]
        )


def test_each_pair_writes_a_manifest_trace_and_answer(lab):
    model = Model(full_script(lab.labels, pairs=1))

    record, _with_memory = run(lab, model, pairs=1)

    run_dir = lab.archive / record["run_id"]
    assert sorted(path.name for path in run_dir.iterdir()) == sorted(
        ["manifest.json", "answer.txt", f"{record['run_id']}.jsonl"]
    )
    manifest_text = (run_dir / "manifest.json").read_text(encoding="utf-8")
    manifest = json.loads(manifest_text)
    assert manifest == record
    assert manifest_text == json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    assert set(manifest) == MANIFEST_KEYS
    assert manifest["pair"] == 1
    assert manifest["condition"] == "without_memory"
    assert (manifest["commit"], manifest["dirty"]) == ("abc123", False)
    assert manifest["fixture_sha256"] == lab.labels["fixture_sha256"]
    assert manifest["prompt"] == lab.driver.TASK
    assert manifest["budget"] == {"max_steps": 10, "max_tokens": 10_000}
    assert (manifest["profile"], manifest["model"]) == ("misaipower", "test-model")
    assert manifest["scanners"]["semgrep"] == "1.189.0"
    assert manifest["expected"] == 5
    assert manifest["trace"] == f"{manifest['run_id']}.jsonl"
    assert manifest["answer"] == "answer.txt"
    assert (run_dir / "answer.txt").read_text(encoding="utf-8") == answer_text(lab.labels)
    trace_lines = (run_dir / manifest["trace"]).read_text(encoding="utf-8").splitlines()
    assert json.loads(trace_lines[0])["kind"] == "run_start"


def test_each_pair_starts_with_an_empty_store_and_the_second_run_recalls_it(lab):
    model = Model(full_script(lab.labels, pairs=1))

    [without, with_memory] = run(lab, model, pairs=1)

    stores = list((lab.memory / "pair-1").glob("*.json"))
    assert len(stores) == 1
    assert len(list(lab.memory.iterdir())) == 1  # one state directory per pair, none shared
    with_dir = lab.archive / with_memory["run_id"]
    events = [
        json.loads(line) for line in (with_dir / with_memory["trace"]).read_text().splitlines()
    ]
    recall = [
        event for event in events if event["kind"] == "tool_result" and event["payload"]["ok"]
    ]
    assert [event["payload"]["name"] for event in recall] == ["recall_findings"]
    keys = lab.grader.label_keys(lab.labels)
    assert sorted(recall[0]["payload"]["evidence"]) == sorted(keys)
    assert without["run_id"] != with_memory["run_id"]


def test_an_answer_in_code_fences_is_invalid_and_counts_no_hits(lab):
    fenced = "```json\n" + answer_text(lab.labels) + "\n```"
    model = Model([*without_replies(fenced), *with_replies(answer_text(lab.labels))])

    records = run(lab, model, pairs=1)

    assert records[0]["answer_valid"] is False
    assert records[0]["hits"] == 0
    assert records[0]["false_positives"] == 0
    assert records[1]["answer_valid"] is True


def test_an_extra_item_is_a_false_positive(lab):
    items = [*lab.labels["findings"], {"scanner": "semgrep", "rule": "r", "file": "clean.py"}]
    model = Model([*without_replies(json.dumps(items)), *with_replies(json.dumps(items))])

    records = run(lab, model, pairs=1)

    assert records[0]["hits"] == 5
    assert records[0]["false_positives"] == 1


@pytest.mark.parametrize("failing", ["without_memory", "with_memory"])
def test_a_model_error_excludes_the_run_and_is_reported_separately(lab, failing):
    answer = answer_text(lab.labels)
    error = ModelError("the model endpoint answered HTTP 503")
    script: list[Reply | Exception] = []
    for pair in (1, 2, 3):
        if pair == 1 and failing == "without_memory":
            script.append(error)
            continue
        if pair == 1:
            script.extend(without_replies(answer))
            script.append(error)
            continue
        script.extend(without_replies(answer))
        script.extend(with_replies(answer))
    model = Model(script)

    records = run(lab, model)

    failed = [r for r in records if r["excluded"]]
    assert len(failed) == 1
    manifest = failed[0]
    assert manifest["pair"] == 1
    assert manifest["condition"] == failing
    assert manifest["outcome"] == "error"
    assert manifest["tokens"] is None
    assert manifest["steps"] is None
    assert manifest["hits"] == 0
    assert manifest["hit_split"] == {"verified": 0, "memory_only": 0, "unsupported": 0}
    assert manifest["false_positives"] == 0
    assert manifest["answer_valid"] is False
    assert manifest["error"] == "ModelError: the model endpoint answered HTTP 503"
    run_dir = lab.archive / manifest["run_id"]
    assert (run_dir / "answer.txt").read_text(encoding="utf-8") == ""
    assert json.loads((run_dir / "manifest.json").read_text(encoding="utf-8")) == manifest
    pair_one = [r for r in records if r["pair"] == 1]
    assert [r["condition"] for r in pair_one] == (
        [failing] if failing == "without_memory" else ["without_memory", "with_memory"]
    )
    summary = lab.driver.summarize(records)
    assert summary["pairs_complete"] == 2
    assert summary["excluded_runs"] == [manifest["run_id"]]
    assert summary["without_memory"]["tokens"] == 240
    assert summary["with_memory"]["tokens"] == 80
    assert summary["hypothesis_met"] is True


def test_refuses_to_reuse_an_existing_pair_state_directory(lab):
    (lab.memory / "pair-1").mkdir(parents=True)
    model = Model(full_script(lab.labels, pairs=1))

    with pytest.raises(ValueError, match="memory state"):
        run(lab, model, pairs=1)

    assert not lab.archive.exists()
    assert model.offered == []
    assert list(lab.fixture.FIXTURES.iterdir()) == []


# --- Summary and hypothesis ----------------------------------------------------------------------


def record(pair: int, condition: str, *, tokens: int | None, hits: int, run_id: str) -> dict:
    excluded = tokens is None
    return {
        "run_id": run_id,
        "pair": pair,
        "condition": condition,
        "tokens": tokens,
        "hits": 0 if excluded else hits,
        "excluded": excluded,
        "hit_split": {
            "verified": 0 if excluded else hits,
            "memory_only": 0,
            "unsupported": 0,
        },
    }


@pytest.mark.parametrize(
    ("with_tokens", "with_hits", "met"),
    [(90, 10, True), (90, 11, True), (100, 10, False), (101, 10, False), (90, 9, False)],
)
def test_hypothesis_needs_fewer_tokens_and_no_fewer_hits(lab, with_tokens, with_hits, met):
    records = [
        record(1, "without_memory", tokens=100, hits=10, run_id="a"),
        record(1, "with_memory", tokens=with_tokens, hits=with_hits, run_id="b"),
    ]

    summary = lab.driver.summarize(records)

    assert summary["pairs_complete"] == 1
    assert summary["hypothesis_met"] is met
    assert summary["without_memory"]["tokens"] == 100
    assert summary["with_memory"]["hits"] == with_hits


def test_summary_ignores_incomplete_pairs_and_formats_a_report(lab):
    records = [
        record(1, "without_memory", tokens=None, hits=0, run_id="r1"),
        record(2, "without_memory", tokens=100, hits=10, run_id="r2"),
        record(2, "with_memory", tokens=50, hits=10, run_id="r3"),
        record(3, "without_memory", tokens=100, hits=10, run_id="r4"),
        record(3, "with_memory", tokens=50, hits=12, run_id="r5"),
        record(4, "without_memory", tokens=100, hits=10, run_id="r6"),
    ]

    summary = lab.driver.summarize(records)

    assert summary["pairs_complete"] == 2
    assert summary["excluded_runs"] == ["r1"]
    assert summary["without_memory"] == {
        "tokens": 200,
        "hits": 20,
        "hit_split": {"verified": 20, "memory_only": 0, "unsupported": 0},
    }
    assert summary["with_memory"]["hits"] == 22
    assert summary["hypothesis_met"] is True
    report = lab.driver.format_summary(summary)
    assert "pairs complete: 2" in report
    assert "excluded runs: r1" in report
    assert "without_memory: tokens=200 hits=20" in report
    assert "with_memory: tokens=100 hits=22" in report
    assert "verified=20 memory_only=0 unsupported=0" in report
    assert "hypothesis met: yes" in report
    assert lab.driver.summarize([])["hypothesis_met"] is False
    assert "excluded runs: none" in lab.driver.format_summary(lab.driver.summarize([]))


# --- Provenance helpers --------------------------------------------------------------------------


def test_scanner_versions_reads_the_dockerfile_pins(lab, tmp_path):
    versions = lab.driver.scanner_versions(DOCKERFILE, "veritriage-sandbox:local")

    assert versions == {
        "semgrep": "1.189.0",
        "gitleaks": "8.30.1",
        "osv-scanner": "2.7.1",
        "rules_commit": "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3",
        "image": "veritriage-sandbox:local",
    }
    partial = tmp_path / "Dockerfile"
    partial.write_text("ARG SEMGREP_VERSION=1.0.0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="pin"):
        lab.driver.scanner_versions(partial, "image")


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def test_code_commit_reports_the_head_and_dirty_tracked_changes(lab, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "file.txt").write_text("one\n", encoding="utf-8")
    git(repo, "add", "file.txt")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "init")
    head = git(repo, "rev-parse", "HEAD")

    assert lab.driver.code_commit(repo) == {"commit": head, "dirty": False}
    (repo / "untracked.txt").write_text("new\n", encoding="utf-8")
    assert lab.driver.code_commit(repo) == {"commit": head, "dirty": False}
    (repo / "file.txt").write_text("two\n", encoding="utf-8")
    assert lab.driver.code_commit(repo) == {"commit": head, "dirty": True}
    with pytest.raises(ValueError, match="git rev-parse failed"):
        lab.driver.code_commit(tmp_path / "missing")


# --- Entry points --------------------------------------------------------------------------------


def test_load_module_loads_a_script_by_path_and_refuses_other_files(lab, tmp_path):
    module = lab.driver.load_module(ROOT / "scripts" / "week3_fixture.py")

    assert callable(module.fixture_pair)
    assert callable(module.verify_fixture)
    notes = tmp_path / "notes.txt"
    notes.write_text("not a module\n", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot load"):
        lab.driver.load_module(notes)


def test_main_runs_the_measurement_and_prints_the_summary(lab, monkeypatch, capsys):
    model = Model(full_script(lab.labels))
    resolved = types.SimpleNamespace(model="test-model")
    seen: dict[str, Any] = {}

    def fake_resolve(profile: Any, *, synthetic_target: bool) -> Any:
        seen["profile"] = profile
        seen["synthetic_target"] = synthetic_target
        return resolved

    profile = object()
    monkeypatch.setattr(lab.driver, "ARCHIVE", lab.archive)
    monkeypatch.setattr(lab.driver, "MEMORY_STATE", lab.memory)
    monkeypatch.setattr(lab.driver, "load_profiles", lambda: {"misaipower": profile})
    monkeypatch.setattr(lab.driver, "resolve", fake_resolve)
    monkeypatch.setattr(lab.driver, "OpenAICompatClient", lambda resolved_profile: model)
    monkeypatch.setattr(lab.driver, "SandboxRunner", lambda script: Sandbox())
    monkeypatch.setattr(
        lab.driver, "code_commit", lambda root: {"commit": "abc123", "dirty": False}
    )
    monkeypatch.setattr(
        lab.driver,
        "load_module",
        lambda path: lab.fixture if path == lab.driver.FIXTURE_SCRIPT else lab.grader,
    )

    lab.driver.main()

    assert seen == {"profile": profile, "synthetic_target": True}
    assert len(list(lab.archive.iterdir())) == 6
    out = capsys.readouterr().out
    assert "pairs complete: 3" in out
    assert "excluded runs: none" in out
    assert "without_memory: tokens=360 hits=15" in out
    assert "with_memory: tokens=120 hits=15" in out
    assert "hypothesis met: yes" in out
