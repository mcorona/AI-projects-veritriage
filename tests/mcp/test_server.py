"""The MCP server's contract for its first two tools, run_gitleaks and run_semgrep.

The tests drive the server the way a real client does, through the SDK's in-process `Client`, so
they cover the tools and the protocol together without sockets. The sandbox is replaced by a
scripted runner; the canned scanner output has the exact shape the real scanners produced in the
sandbox on 2026-12-16 (gitleaks 8.30.1, semgrep 1.189.0).

Every scan tool returns one text block holding JSON:

    {"scanner": ..., "path": ..., "total": <all findings>, "returned": <in this answer>,
     "findings": [...]}

Every refusal or failure is an error result (`is_error`) whose text says what happened, why, and
what to do next, and nothing invalid ever reaches the sandbox.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest
from mcp import Client, MCPError

from veritriage.mcp.server import MAX_OUTPUT_CHARS, build_server
from veritriage.tools import ToolError
from veritriage.tools.sandbox import Outcome

pytestmark = pytest.mark.anyio

SCAN_TOOLS = ("run_gitleaks", "run_semgrep")
SCAN_SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "maxLength": 255},
        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
    },
    "required": ["path"],
    "additionalProperties": False,
}


class ScriptedRunner:
    """Stands in for the sandbox: records every argument list, then returns or raises."""

    def __init__(self, outcome: Outcome | None = None, raises: Exception | None = None) -> None:
        self.outcome = outcome or Outcome(0, "[]", "")
        self.raises = raises
        self.calls: list[tuple[Path, list[str]]] = []

    def run(self, repo: Path, argv: Sequence[str]) -> Outcome:
        self.calls.append((repo, list(argv)))
        if self.raises is not None:
            raise self.raises
        return self.outcome


def gitleaks_report(count: int) -> str:
    """gitleaks --redact --report-format json output, as the sandbox prints it."""
    return json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Detected a Generic API Key.",
                "StartLine": index + 1,
                "EndLine": index + 1,
                "File": f"/workspace/app/settings_{index}.py",
                # Redacted inside the sandbox; the server must not rely on that alone.
                "Match": "SENTINEL-raw-match",
                "Secret": "SENTINEL-raw-secret",
                "Entropy": 4.79,
                "Fingerprint": f"/workspace/app/settings_{index}.py:generic-api-key:{index + 1}",
            }
            for index in range(count)
        ]
    )


def semgrep_report(count: int) -> str:
    """semgrep --json output, as the sandbox prints it."""
    return json.dumps(
        {
            "version": "1.189.0",
            "results": [
                {
                    "check_id": "opt.veritriage.python.lang.security.audit.subprocess-shell-true",
                    "path": f"/workspace/app/views_{index}.py",
                    "start": {"line": index + 1, "col": 5, "offset": 0},
                    "end": {"line": index + 1, "col": 40, "offset": 35},
                    "extra": {
                        "message": "Found 'subprocess' function with 'shell=True'.",
                        "severity": "ERROR",
                        # Source text can hold secrets; the server never returns it.
                        "lines": "SENTINEL-source-line",
                        "metadata": {"cwe": ["CWE-78"]},
                    },
                }
                for index in range(count)
            ],
            "errors": [],
        }
    )


REPORTS = {"run_gitleaks": gitleaks_report, "run_semgrep": semgrep_report}


async def call(root: Path, runner: ScriptedRunner, tool: str, arguments: dict):
    async with Client(build_server(root, runner)) as client:
        return await client.call_tool(tool, arguments)


def text_of(result) -> str:
    return "".join(block.text for block in result.content)


def payload(result) -> dict:
    assert not result.is_error, text_of(result)
    return json.loads(text_of(result))


# --- The tool list ------------------------------------------------------------------------------


async def test_the_server_lists_both_scan_tools_with_strict_schemas(tmp_path):
    async with Client(build_server(tmp_path, ScriptedRunner())) as client:
        listed = {tool.name: tool for tool in (await client.list_tools()).tools}

    for name in SCAN_TOOLS:
        assert listed[name].input_schema == SCAN_SCHEMA
        assert listed[name].description  # the model routes on it


# --- run_gitleaks -------------------------------------------------------------------------------


async def test_run_gitleaks_scans_the_path_in_the_sandbox_with_redaction(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(1), ""))

    await call(tmp_path, runner, "run_gitleaks", {"path": "app"})

    repo, argv = runner.calls[0]
    assert repo == tmp_path.resolve()
    assert argv[:2] == ["gitleaks", "dir"]
    assert "--redact" in argv  # the secret never leaves the sandbox
    assert argv[argv.index("--report-format") + 1] == "json"
    assert argv[argv.index("--report-path") + 1] == "-"  # the report goes to stdout
    assert argv[argv.index("--exit-code") + 1] == "0"  # a leak is a finding, not a failure
    assert argv[-2:] == ["--", "/workspace/app"]  # the path can never be read as an option


async def test_run_gitleaks_returns_findings_with_repository_relative_files(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(1), ""))

    result = payload(await call(tmp_path, runner, "run_gitleaks", {"path": "app"}))

    assert result == {
        "scanner": "gitleaks",
        "path": "app",
        "total": 1,
        "returned": 1,
        "findings": [
            {
                "id": "gitleaks-1",
                "rule": "generic-api-key",
                "file": "app/settings_0.py",
                "line": 1,
                "description": "Detected a Generic API Key.",
            }
        ],
    }


async def test_run_gitleaks_never_returns_the_secret_even_if_the_sandbox_leaks_it(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(3), ""))

    result = await call(tmp_path, runner, "run_gitleaks", {"path": "app"})

    assert "SENTINEL-raw" not in text_of(result)


async def test_run_gitleaks_with_no_findings_says_so(tmp_path):
    runner = ScriptedRunner(Outcome(0, "[]", ""))

    result = payload(await call(tmp_path, runner, "run_gitleaks", {"path": "app"}))

    assert (result["total"], result["returned"], result["findings"]) == (0, 0, [])


# --- run_semgrep --------------------------------------------------------------------------------


async def test_run_semgrep_scans_the_path_in_the_sandbox_with_the_vendored_rules(tmp_path):
    runner = ScriptedRunner(Outcome(0, semgrep_report(1), ""))

    await call(tmp_path, runner, "run_semgrep", {"path": "app"})

    repo, argv = runner.calls[0]
    assert repo == tmp_path.resolve()
    assert argv[:2] == ["semgrep", "scan"]
    assert argv[argv.index("--config") + 1] == "/opt/veritriage/semgrep-rules.json"
    assert "--json" in argv
    assert "--metrics=off" in argv  # nothing about the scan leaves the machine
    assert argv[-2:] == ["--", "/workspace/app"]


async def test_run_semgrep_returns_findings_with_short_rule_ids_and_relative_files(tmp_path):
    runner = ScriptedRunner(Outcome(0, semgrep_report(1), ""))

    result = payload(await call(tmp_path, runner, "run_semgrep", {"path": "app"}))

    assert result == {
        "scanner": "semgrep",
        "path": "app",
        "total": 1,
        "returned": 1,
        "findings": [
            {
                "id": "semgrep-1",
                # The "opt.veritriage." prefix is where the rules file lives, not the rule.
                "rule": "python.lang.security.audit.subprocess-shell-true",
                "file": "app/views_0.py",
                "line": 1,
                "severity": "ERROR",
                "message": "Found 'subprocess' function with 'shell=True'.",
            }
        ],
    }


async def test_run_semgrep_never_returns_source_lines(tmp_path):
    runner = ScriptedRunner(Outcome(0, semgrep_report(3), ""))

    result = await call(tmp_path, runner, "run_semgrep", {"path": "app"})

    assert "SENTINEL-source-line" not in text_of(result)


# --- Both scan tools ----------------------------------------------------------------------------


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_findings_are_capped_at_20_by_default_and_at_limit_when_given(tmp_path, tool):
    runner = ScriptedRunner(Outcome(0, REPORTS[tool](30), ""))

    default = payload(await call(tmp_path, runner, tool, {"path": "app"}))
    limited = payload(await call(tmp_path, runner, tool, {"path": "app", "limit": 5}))

    assert (default["total"], default["returned"], len(default["findings"])) == (30, 20, 20)
    assert (limited["total"], limited["returned"], len(limited["findings"])) == (30, 5, 5)
    assert [f["id"] for f in limited["findings"]] == [f"{tool[4:]}-{n}" for n in range(1, 6)]


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_the_path_dot_scans_the_whole_repository(tmp_path, tool):
    runner = ScriptedRunner(Outcome(0, REPORTS[tool](0), ""))

    payload(await call(tmp_path, runner, tool, {"path": "."}))

    assert runner.calls[0][1][-2:] == ["--", "/workspace"]


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_an_option_like_path_stays_a_path(tmp_path, tool):
    runner = ScriptedRunner(Outcome(0, REPORTS[tool](0), ""))

    await call(tmp_path, runner, tool, {"path": "--config=attacker.json"})

    assert runner.calls[0][1][-2:] == ["--", "/workspace/--config=attacker.json"]


# --- Refusals: nothing invalid reaches the sandbox ----------------------------------------------


@pytest.mark.parametrize("tool", SCAN_TOOLS)
@pytest.mark.parametrize(
    ("arguments", "rule"),
    [
        ({"path": "../outside"}, "'..'"),
        ({"path": "/etc"}, "relative"),
        ({"path": "app", "evil": "x"}, "unknown argument"),
        ({}, "missing required"),
        ({"path": 5}, "must be a string"),
        ({"path": "app", "limit": "7"}, "must be an integer"),
        ({"path": "app", "limit": True}, "must be an integer"),
        ({"path": "app", "limit": 0}, "at least 1"),
        ({"path": "app", "limit": 51}, "at most 50"),
    ],
)
async def test_invalid_arguments_are_refused_before_the_sandbox(tmp_path, tool, arguments, rule):
    runner = ScriptedRunner()

    result = await call(tmp_path, runner, tool, arguments)

    assert result.is_error
    assert rule in text_of(result)
    assert runner.calls == []


async def test_an_unknown_tool_is_refused(tmp_path):
    runner = ScriptedRunner()

    result = await call(tmp_path, runner, "run_shell", {"path": "app"})

    assert result.is_error
    assert "unknown tool" in text_of(result)
    assert runner.calls == []


# --- Failures: what happened, why, and what to do next ------------------------------------------


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_a_scanner_failure_names_the_scanner_and_its_reason(tmp_path, tool):
    runner = ScriptedRunner(Outcome(2, "", "Invalid scanning root: /workspace/missing"))

    result = await call(tmp_path, runner, tool, {"path": "missing"})

    assert result.is_error
    assert f"{tool[4:]} failed" in text_of(result)
    assert "Invalid scanning root" in text_of(result)


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_a_flood_of_stderr_cannot_flood_the_context(tmp_path, tool):
    runner = ScriptedRunner(Outcome(2, "", "E" * 100_000))

    result = await call(tmp_path, runner, tool, {"path": "app"})

    assert result.is_error
    assert len(text_of(result)) <= 500


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_a_timeout_suggests_a_narrower_path(tmp_path, tool):
    runner = ScriptedRunner(raises=ToolError("the sandboxed command timed out"))

    result = await call(tmp_path, runner, tool, {"path": "."})

    assert result.is_error
    assert "timed out" in text_of(result)
    assert "narrower path" in text_of(result)


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_output_that_is_not_the_scanner_report_is_an_error_not_a_crash(tmp_path, tool):
    for stdout in ("not json", "{}", '{"results": "nope"}', "[1, 2]", "null"):
        runner = ScriptedRunner(Outcome(0, stdout, ""))

        result = await call(tmp_path, runner, tool, {"path": "app"})

        assert result.is_error, stdout
        assert "could not parse" in text_of(result), stdout


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_oversized_output_is_refused_before_parsing(tmp_path, tool):
    huge = REPORTS[tool](1) + " " * MAX_OUTPUT_CHARS  # valid JSON, but past the cap
    runner = ScriptedRunner(Outcome(0, huge, ""))

    result = await call(tmp_path, runner, tool, {"path": "."})

    assert result.is_error
    assert "too large" in text_of(result)
    assert "narrower path" in text_of(result)


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_output_at_the_cap_is_not_refused(tmp_path, tool):
    report = REPORTS[tool](1)
    exactly = report + " " * (MAX_OUTPUT_CHARS - len(report))  # at the cap, not past it
    runner = ScriptedRunner(Outcome(0, exactly, ""))

    result = payload(await call(tmp_path, runner, tool, {"path": "app"}))

    assert result["total"] == 1


async def test_an_internal_crash_does_not_leak_internal_detail(tmp_path):
    runner = ScriptedRunner(raises=RuntimeError("/Users/someone/private/state"))

    try:
        result = await call(tmp_path, runner, "run_gitleaks", {"path": "app"})
    except MCPError as error:  # the SDK's own fail-closed path is acceptable
        assert "/Users/someone" not in str(error)
    else:
        assert result.is_error
        assert "/Users/someone" not in text_of(result)
