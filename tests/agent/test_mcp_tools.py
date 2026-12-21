"""The adapter that exposes the ADR-004 MCP scanner server as agent-loop tools (ADR-007).

The loop takes `Tool` objects; the scanner server speaks MCP. `open_scan_tools` bridges one
client session in a worker thread, forwards each successful scan envelope to the recorder, and
attaches the canonical finding keys as trace evidence before the loop clips the output. The
sandbox is replaced by a scripted runner; every refusal is checked against the server's own.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import mcp_types as types
import pytest
from mcp.server.lowlevel import Server as McpServer

from veritriage.agent import mcp_tools
from veritriage.agent.loop import SYSTEM_PROMPT, Budget, run_agent
from veritriage.agent.mcp_tools import open_scan_tools
from veritriage.agent.memory import RunMemory, finding_key
from veritriage.llm.client import Message, Reply, ToolCall, ToolSpec
from veritriage.mcp.server import SCAN_TOOLS
from veritriage.tools import Tool, ToolError
from veritriage.tools.sandbox import Outcome
from veritriage.trace import TraceWriter, read_trace

NOW = 1_800_000_000
SERVER_TOOLS = [*SCAN_TOOLS, "get_scan_capabilities", "read_finding"]
SEMGREP_RULE = "python.lang.security.audit.eval-detected"
SEMGREP_KEY = finding_key("semgrep", {"rule": SEMGREP_RULE, "file": "app.py", "line": 3})
SECRET_KEY = finding_key("gitleaks", {"rule": "github-pat", "file": "config.py", "line": 1})
OSV_KEY = finding_key(
    "osv",
    {
        "file": "requirements.txt",
        "package": "pyyaml",
        "version": "5.3.1",
        "ecosystem": "PyPI",
        "advisories": ["PYSEC-2021-142"],
    },
)
TOOL_BY_BINARY = {
    "gitleaks": "run_gitleaks",
    "semgrep": "run_semgrep",
    "osv-scanner": "run_osv_scan",
}


class ScriptedRunner:
    """Stands in for the sandbox: records every argument list, then returns its report."""

    def __init__(self, reports: dict[str, str] | None = None, failure: Exception | None = None):
        self.reports = reports or {}
        self.failure = failure
        self.calls: list[tuple[Path, list[str]]] = []

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome:
        self.calls.append((repo, list(argv)))
        if self.failure is not None:
            raise self.failure
        name = TOOL_BY_BINARY.get(argv[0], "")
        return Outcome(1 if argv[0] == "osv-scanner" else 0, self.reports.get(name, ""), "")


def semgrep_report() -> str:
    return json.dumps(
        {
            "version": "1.189.0",
            "results": [
                {
                    "check_id": f"opt.veritriage.{SEMGREP_RULE}",
                    "path": "/workspace/app.py",
                    "start": {"line": 3, "col": 1, "offset": 0},
                    "end": {"line": 3, "col": 20, "offset": 19},
                    "extra": {
                        "message": "Found eval.",
                        "severity": "ERROR",
                        "lines": "value = eval(sys.argv[1])",
                        "metadata": {"cwe": ["CWE-95"], "references": []},
                    },
                }
            ],
            "errors": [],
        }
    )


def gitleaks_report() -> str:
    return json.dumps(
        [
            {
                "RuleID": "github-pat",
                "Description": "Detected a GitHub Personal Access Token.",
                "StartLine": 1,
                "EndLine": 1,
                "File": "/workspace/config.py",
                "Match": "SENTINEL-raw-match",
                "Secret": "SENTINEL-raw-secret",
                "Entropy": 4.5,
                "Fingerprint": "/workspace/config.py:github-pat:1",
            }
        ]
    )


def osv_report() -> str:
    def affected(name: str) -> dict[str, Any]:
        return {
            "package": {"ecosystem": "PyPI", "name": name},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.0.1"}]}],
        }

    vulnerability = {
        "id": "PYSEC-2021-142",
        "aliases": ["CVE-2020-1747"],
        "summary": "Advisory PYSEC-2021-142 in pyyaml",
        "details": "SENTINEL-advisory-details",
        "affected": [affected("pyyaml"), affected("pyyaml-other")],
        "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/PYSEC-2021-142"}],
    }
    package = {
        "package": {"name": "pyyaml", "version": "5.3.1", "ecosystem": "PyPI"},
        "vulnerabilities": [vulnerability],
        "groups": [
            {"ids": ["PYSEC-2021-142"], "aliases": ["CVE-2020-1747"], "max_severity": "8.6"}
        ],
    }
    source = {"path": "/workspace/requirements.txt", "type": "lockfile"}
    return json.dumps({"results": [{"source": source, "packages": [package]}]})


ALL_REPORTS = {
    "run_semgrep": semgrep_report(),
    "run_gitleaks": gitleaks_report(),
    "run_osv_scan": osv_report(),
}
EXPECTED_KEYS = {"run_semgrep": SEMGREP_KEY, "run_gitleaks": SECRET_KEY, "run_osv_scan": OSV_KEY}


class Recorder:
    """A memory stand-in that keeps every call it receives."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def __call__(self, tool_name: str, envelope: Any) -> None:
        self.calls.append((tool_name, envelope))


class ScriptedClient:
    """A model that answers from a script and keeps every tool list and conversation it saw."""

    def __init__(self, replies: Sequence[Reply]) -> None:
        self._replies = list(replies)
        self.seen: list[list[Message]] = []
        self.seen_tools: list[list[ToolSpec]] = []

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> Reply:
        self.seen.append(list(messages))
        self.seen_tools.append(list(tools))
        if not self._replies:
            raise AssertionError("the loop called the model more often than the script allows")
        return self._replies.pop(0)


def call(name: str, arguments: dict[str, Any], call_id: str = "c1") -> Reply:
    tool_call = ToolCall(id=call_id, name=name, arguments=json.dumps(arguments))
    return Reply(text="", tool_calls=(tool_call,), total_tokens=10)


def answer(text: str, tokens: int = 10) -> Reply:
    return Reply(text=text, tool_calls=(), total_tokens=tokens)


@contextmanager
def session(root: Path, runner: ScriptedRunner, recorder: Recorder | None = None):
    """The open tools of one session, keyed by name, valid only inside the block."""
    with open_scan_tools(root, runner, recorder) as tools:
        yield {tool.spec.name: tool for tool in tools}


def pick(tools: Sequence[Tool], name: str) -> Tool:
    [tool] = [item for item in tools if item.spec.name == name]
    return tool


def test_lists_the_server_tools_in_order_with_their_schemas(tmp_path):
    with open_scan_tools(tmp_path, ScriptedRunner(), None) as tools:
        assert [tool.spec.name for tool in tools] == SERVER_TOOLS
        assert all(tool.spec.description for tool in tools)
        scan_schema = tools[0].spec.parameters
        assert scan_schema["required"] == ["path"]
        assert scan_schema["additionalProperties"] is False
        assert tools[-2].spec.parameters["additionalProperties"] is False


def test_a_scan_returns_the_server_text_and_records_the_parsed_envelope(tmp_path):
    runner = ScriptedRunner({"run_semgrep": semgrep_report()})
    recorder = Recorder()
    with session(tmp_path, runner, recorder) as tools:
        tool = tools["run_semgrep"]
        output = tool.run({"path": "."})

        envelope = json.loads(output)
        assert envelope["scanner"] == "semgrep"
        assert envelope["total"] == envelope["returned"] == 1
        assert envelope["findings"][0]["file"] == "app.py"
        assert len(runner.calls) == 1
        assert recorder.calls == [("run_semgrep", envelope)]
        assert tool.evidence is not None
        assert tool.evidence(output) == (SEMGREP_KEY,)


@pytest.mark.parametrize("name", list(SCAN_TOOLS))
def test_every_scan_tool_records_its_own_findings_and_evidence(tmp_path, name):
    recorder = Recorder()
    with session(tmp_path, ScriptedRunner(ALL_REPORTS), recorder) as tools:
        tool = tools[name]
        output = tool.run({"path": "."})

        assert [called for called, _ in recorder.calls] == [name]
        assert recorder.calls[0][1]["scanner"] == SCAN_TOOLS[name]["scanner"]
        assert tool.evidence is not None
        assert tool.evidence(output) == (EXPECTED_KEYS[name],)


def test_an_error_result_raises_tool_error_with_the_server_message(tmp_path):
    runner = ScriptedRunner(ALL_REPORTS)
    recorder = Recorder()
    with session(tmp_path, runner, recorder) as tools:
        with pytest.raises(ToolError, match="path must be relative and must not contain"):
            tools["run_semgrep"].run({"path": "../x"})

    assert runner.calls == []
    assert recorder.calls == []


def test_a_failing_scanner_raises_tool_error_without_recording(tmp_path):
    runner = ScriptedRunner(failure=ToolError("the sandboxed command timed out"))
    recorder = Recorder()
    with session(tmp_path, runner, recorder) as tools:
        with pytest.raises(ToolError, match="timed out"):
            tools["run_osv_scan"].run({"path": "."})

    assert len(runner.calls) == 1
    assert recorder.calls == []


def test_read_finding_uses_the_cache_of_the_same_session(tmp_path):
    runner = ScriptedRunner(ALL_REPORTS)
    recorder = Recorder()
    with session(tmp_path, runner, recorder) as tools:
        scanned = tools["run_semgrep"].run({"path": "."})
        finding_id = json.loads(scanned)["findings"][0]["id"]
        detail = tools["read_finding"].run({"scanner": "semgrep", "finding_id": finding_id})
        capabilities = tools["get_scan_capabilities"].run({})

        assert json.loads(detail)["finding"]["rule"] == SEMGREP_RULE
        assert json.loads(capabilities)["tools"][0]["tool"] == "run_gitleaks"
        assert [called for called, _ in recorder.calls] == ["run_semgrep"]
        assert tools["read_finding"].evidence is None
        assert tools["get_scan_capabilities"].evidence is None


def test_evidence_is_empty_for_non_json_text_and_not_a_scan_envelope(tmp_path):
    with session(tmp_path, ScriptedRunner({"run_gitleaks": "[]"})) as tools:
        semgrep = tools["run_semgrep"]
        assert semgrep.evidence is not None
        assert semgrep.evidence("not json at all") == ()
        assert semgrep.evidence("[" * 50_000) == ()
        assert semgrep.evidence(json.dumps({"findings": []})) == ()
        assert semgrep.evidence(json.dumps({"scanner": "semgrep", "findings": []})) == ()
        empty = tools["run_gitleaks"].run({"path": "."})
        assert json.loads(empty)["findings"] == []
        assert tools["run_gitleaks"].evidence is not None
        assert tools["run_gitleaks"].evidence(empty) == ()


def two_block_server() -> McpServer:
    """An MCP server whose answers do not come from the real scanner server."""

    async def list_tools(ctx, params):
        return types.ListToolsResult(
            tools=[
                types.Tool(name=name, description=name, input_schema={"type": "object"})
                for name in ("run_semgrep", "get_scan_capabilities", "read_finding")
            ]
        )

    async def call_tool(ctx, params):
        if params.name == "read_finding":
            return types.CallToolResult(content=[], is_error=True)
        blocks = {"run_semgrep": ("not ", "json"), "get_scan_capabilities": ('{"a":', "1}")}
        content = [types.TextContent(type="text", text=text) for text in blocks[params.name]]
        return types.CallToolResult(content=content)

    return McpServer("two-block", on_list_tools=list_tools, on_call_tool=call_tool)


def test_text_blocks_are_joined_and_unparseable_scan_text_is_not_recorded(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp_tools, "build_server", lambda root, runner: two_block_server())
    recorder = Recorder()
    with open_scan_tools(tmp_path, ScriptedRunner(), recorder) as tools:
        semgrep = pick(tools, "run_semgrep")
        assert semgrep.run({"path": "."}) == "not \njson"
        assert semgrep.evidence is not None
        assert semgrep.evidence("not \njson") == ()
        assert pick(tools, "get_scan_capabilities").run({}) == '{"a":\n1}'
        with pytest.raises(ToolError, match="failed without a message"):
            pick(tools, "read_finding").run({})
    assert recorder.calls == []


def test_closing_the_block_closes_the_session(tmp_path):
    with open_scan_tools(tmp_path, ScriptedRunner(), None) as tools:
        first = pick(tools, "get_scan_capabilities")

    with pytest.raises(RuntimeError):
        first.run({})


def test_a_loop_run_traces_evidence_and_a_later_run_recalls_it(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    state = tmp_path / "state"
    reports = {"run_semgrep": semgrep_report()}
    cold = RunMemory(root, state, run_id="cold-run", clock=lambda: NOW)
    client = ScriptedClient([call("run_semgrep", {"path": "."}), answer("One finding.")])
    with TraceWriter(tmp_path / "traces", run_id="cold-run") as trace:
        with open_scan_tools(root, ScriptedRunner(reports), cold.record_scan) as tools:
            result = run_agent(client, tools, "Find issues.", Budget(5, 1_000), trace)
        trace_path = trace.path

    assert result.outcome == "finished"
    events = list(read_trace(trace_path))
    [tool_result] = [event for event in events if event.kind == "tool_result"]
    assert tool_result.payload["ok"] is True
    assert tool_result.payload["evidence"] == [SEMGREP_KEY]
    assert all("SENTINEL" not in json.dumps(event.payload) for event in events)
    warm = RunMemory(root, state, run_id="warm-run", clock=lambda: NOW + 1)
    recalled = json.loads(warm.recall_tool().run({}))
    assert [entry["key"] for entry in recalled["findings"]] == [SEMGREP_KEY]
    assert [tool.name for tool in client.seen_tools[0]] == SERVER_TOOLS
    assert client.seen[0][0].content == SYSTEM_PROMPT
