"""The MCP server for one repository: two scanner tools whose every scan runs in the sandbox.

Design (ADR-004): the SDK's low-level `Server`, not `MCPServer`. The high-level server drops unknown
arguments and coerces "7" and true into integers; the low-level one hands over the raw arguments,
so `veritriage.tools.schema.check_arguments` stays the one validator for every tool call.

`run_gitleaks` and `run_semgrep` share one schema, one sandbox reader, and one success envelope.
Each finding is rebuilt field by field, so a sandbox that leaked a secret or a source line could
not put it into the model's answer. The contract is `tests/mcp/test_server.py`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import mcp_types as types
from mcp.server.lowlevel import Server

from veritriage.tools import ToolError
from veritriage.tools.paths import confine
from veritriage.tools.sandbox import Runner
from veritriage.tools.schema import check_arguments

SCAN_SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "maxLength": 255},
        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
    },
    "required": ["path"],
    "additionalProperties": False,
}

SCAN_TOOLS = ("run_gitleaks", "run_semgrep")

DEFAULT_LIMIT = 20

MAX_OUTPUT_CHARS = 2_000_000
"""Scanner output longer than this is refused before parsing; the fix is a narrower path."""

MAX_STDERR_CHARS = 300
"""A failed scanner's stderr is cut to this many characters before it reaches the model."""


def _error(text: str) -> types.CallToolResult:
    """An error answer the model can read and act on."""
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def _ok(data: dict) -> types.CallToolResult:
    """A successful answer: one text block holding JSON."""
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(data))])


def _scan_ok(scanner: str, path: str, total: int, findings: list) -> types.CallToolResult:
    """The shared success envelope for every scan tool."""
    return _ok(
        {
            "scanner": scanner,
            "path": path,
            "total": total,
            "returned": len(findings),
            "findings": findings,
        }
    )


def _gitleaks_finding(number: int, leak: dict) -> dict:
    """One gitleaks leak, reduced to the fields the model may see. The secret is never copied."""
    return {
        "id": f"gitleaks-{number}",
        "rule": leak["RuleID"],
        "file": leak["File"].removeprefix("/workspace/"),
        "line": leak["StartLine"],
        "description": leak["Description"],
    }


def _semgrep_finding(number: int, finding: dict) -> dict:
    """One semgrep finding, reduced to the fields the model may see."""
    return {
        "id": f"semgrep-{number}",
        # The "opt.veritriage." prefix is where the rules file lives, not part of the rule.
        "rule": finding["check_id"].removeprefix("opt.veritriage."),
        "file": finding["path"].removeprefix("/workspace/"),
        "line": finding["start"]["line"],
        "severity": finding["extra"]["severity"],
        "message": finding["extra"]["message"],
    }


def _gitleaks_argv(target: str) -> list[str]:
    """The gitleaks command for one sandbox path; the secret is redacted inside the sandbox."""
    return [
        "gitleaks",
        "dir",
        "--no-banner",
        "--no-color",
        "--redact",
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--exit-code",
        "0",
        "--log-level",
        "error",
        "--",
        target,
    ]


def _semgrep_argv(target: str) -> list[str]:
    """The semgrep command for one sandbox path, with the vendored rules."""
    return [
        "semgrep",
        "scan",
        # The rules merged at build time into one file (sandbox/merge_rules.py).
        "--config",
        "/opt/veritriage/semgrep-rules.json",
        "--json",
        "--metrics=off",  # nothing about the scan leaves the machine
        "--disable-version-check",  # no network in the sandbox
        "--quiet",
        "--",
        target,
    ]


def _read_report(
    runner: Runner,
    root: Path,
    argv: list[str],
    scanner: str,
    expect: Callable[[str, Any], list],
) -> list:
    """Run a scanner in the sandbox and return its findings, or raise a ToolError with the fix."""
    try:
        outcome = runner.run(root.resolve(), argv)
    except ToolError as err:
        raise ToolError(f"{err}; try a narrower path") from None
    if outcome.returncode != 0:
        raise ToolError(f"{scanner} failed: {outcome.stderr[:MAX_STDERR_CHARS]}")
    if len(outcome.stdout) > MAX_OUTPUT_CHARS:
        raise ToolError(f"the {scanner} report is too large; try a narrower path")
    try:
        report = json.loads(outcome.stdout)
    except ValueError:
        raise ToolError(f"could not parse the {scanner} report") from None
    return expect(scanner, report)


def _expect_gitleaks(scanner: str, report: Any) -> list:
    """gitleaks reports a list of leaks; anything else is not a report."""
    if not isinstance(report, list) or not all(isinstance(leak, dict) for leak in report):
        raise ToolError(f"could not parse the {scanner} report")
    return report


def _expect_semgrep(scanner: str, report: Any) -> list:
    """semgrep reports a dict with a `results` list; anything else is not a report."""
    results = report.get("results") if isinstance(report, dict) else None
    if not isinstance(results, list) or not all(isinstance(finding, dict) for finding in results):
        raise ToolError(f"could not parse the {scanner} report")
    return results


def build_server(root: Path, runner: Runner) -> Server:
    """The MCP server for the repository at `root`; every scan runs through `runner`."""

    async def list_tools(ctx, params):
        # Answer to "what tools do you have?"
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name="run_gitleaks",
                    description="Find leaked secrets under a path. Results are redacted.",
                    input_schema=SCAN_SCHEMA,
                ),
                types.Tool(
                    name="run_semgrep",
                    description="Find insecure code patterns under a path.",
                    input_schema=SCAN_SCHEMA,
                ),
            ]
        )

    async def call_tool(ctx, params):
        if params.name not in SCAN_TOOLS:
            return _error(f"unknown tool: {params.name}")
        arguments = params.arguments or {}
        try:
            check_arguments(SCAN_SCHEMA, arguments)  # 1. the rulebook
            target = (  # 2. the path guard
                "/workspace"
                if arguments["path"] == "."
                else "/workspace/" + confine(root, arguments["path"])
            )
            limit = arguments.get("limit", DEFAULT_LIMIT)
            if params.name == "run_gitleaks":
                scanner = "gitleaks"
                report = _read_report(
                    runner, root, _gitleaks_argv(target), scanner, _expect_gitleaks
                )
                findings = [
                    _gitleaks_finding(n, leak) for n, leak in enumerate(report[:limit], start=1)
                ]
            else:
                scanner = "semgrep"
                report = _read_report(runner, root, _semgrep_argv(target), scanner, _expect_semgrep)
                findings = [
                    _semgrep_finding(n, hit) for n, hit in enumerate(report[:limit], start=1)
                ]
        except ToolError as err:
            return _error(str(err))
        except Exception:
            return _error("the scan failed unexpectedly; try again")
        return _scan_ok(scanner, arguments["path"], len(report), findings)

    return Server("veritriage", on_list_tools=list_tools, on_call_tool=call_tool)
