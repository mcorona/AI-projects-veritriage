"""The MCP server for one repository: three scanner tools whose every scan runs in the sandbox.

Design (ADR-004): the SDK's low-level `Server`, not `MCPServer`. The high-level server drops unknown
arguments and coerces "7" and true into integers; the low-level one hands over the raw arguments,
so `veritriage.tools.schema.check_arguments` stays the one validator for every tool call.

All three scanners share one schema, one sandbox reader, and one success envelope.
Each finding is rebuilt field by field, so a sandbox that leaked a secret or a source line could
not put it into the model's answer. ADR-006: every argument list neutralizes the scanned
repository's own scanner configuration, and a `.gitleaksignore` in the scanned directory is
disclosed in `notes` because no gitleaks flag overrides it. The contract is
`tests/mcp/test_server.py`.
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

NO_ARGUMENTS_SCHEMA = {"type": "object", "properties": {}, "additionalProperties": False}

SCAN_TOOLS = {
    "run_gitleaks": {
        "scanner": "gitleaks",
        "checks": "Find potential secrets in files under a path. Results are redacted.",
        "limits": "Scans current files, not Git history. A match does not prove a key is active. "
        "A .gitleaksignore in the scanned directory can hide findings and is reported in notes.",
        "finding_fields": ["id", "rule", "file", "line", "description"],
    },
    "run_semgrep": {
        "scanner": "semgrep",
        "checks": "Find insecure code patterns under a path.",
        "limits": "Only the bundled Python, generic and YAML rules run.",
        "finding_fields": ["id", "rule", "file", "line", "severity", "message"],
    },
    "run_osv_scan": {
        "scanner": "osv",
        "checks": "Find known vulnerabilities in dependencies listed in lockfiles under a path.",
        "limits": "Only PyPI and npm advisories in the offline database at image build time.",
        "finding_fields": [
            "id",
            "package",
            "version",
            "ecosystem",
            "file",
            "advisories",
            "aliases",
            "max_severity",
        ],
    },
}

DEFAULT_LIMIT = 20

MAX_OUTPUT_CHARS = 2_000_000
"""Scanner output longer than this is refused before parsing; the fix is a narrower path."""

MAX_STDERR_CHARS = 300
"""A failed scanner's stderr is cut to this many characters before it reaches the model."""

MAX_OSV_REFERENCES = 5
"""A cached OSV detail returns at most this many references; the raw list can be far longer."""

READ_SCHEMA = {
    "type": "object",
    "properties": {
        "scanner": {"type": "string", "enum": ["gitleaks", "semgrep", "osv"]},
        "finding_id": {"type": "string", "maxLength": 64},
    },
    "required": ["scanner", "finding_id"],
    "additionalProperties": False,
}

OSV_HINTS = {
    128: "osv found no lockfile under that path; it reads PyPI and npm lockfiles such as "
    "requirements.txt and package-lock.json, so scan a directory that holds one",
}
"""What osv-scanner's known exit codes mean, in words the model can act on."""


def _error(text: str) -> types.CallToolResult:
    """An error answer the model can read and act on."""
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def _ok(data: dict) -> types.CallToolResult:
    """A successful answer: one text block holding JSON."""
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(data))])


def _gitleaks_notes(target: Path) -> list[str]:
    """Check only the directory entry at the confined target, never its contents (ADR-006)."""
    try:
        (target / ".gitleaksignore").lstat()
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError:
        raise ToolError("could not check .gitleaksignore; check directory permissions") from None
    return [
        "Gitleaks honors .gitleaksignore in the scanned directory. "
        "Listed findings may be hidden, so the results may be incomplete."
    ]


def _scan_ok(
    scanner: str, path: str, total: int, findings: list, notes: list[str]
) -> types.CallToolResult:
    """The shared success envelope for every scan tool."""
    return _ok(
        {
            "scanner": scanner,
            "path": path,
            "total": total,
            "returned": len(findings),
            "findings": findings,
            "notes": notes,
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


def _string_list(values: Any) -> list[str]:
    """A list of strings, or an empty list; the raw value is untrusted report content."""
    if not isinstance(values, list):
        return []
    return [value for value in values if isinstance(value, str)]


def _gitleaks_detail(number: int, leak: dict) -> dict:
    """The cached detail: the summary fields plus the safe extras; the secret is never copied."""
    return {
        **_gitleaks_finding(number, leak),
        "end_line": leak["EndLine"],
        "entropy": leak["Entropy"],
    }


def _semgrep_detail(number: int, finding: dict) -> dict:
    """The cached detail: the summary fields plus end line and rule metadata; no source lines."""
    metadata = finding["extra"].get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    return {
        "id": f"semgrep-{number}",
        "rule": finding["check_id"].removeprefix("opt.veritriage."),
        "file": finding["path"].removeprefix("/workspace/"),
        "line": finding["start"]["line"],
        "severity": finding["extra"]["severity"],
        "message": finding["extra"]["message"],
        "end_line": finding["end"]["line"],
        "cwe": _string_list(metadata.get("cwe")),
        "references": _string_list(metadata.get("references")),
    }


def _first_summary(advisories: Any) -> str:
    """The first non-empty summary among the advisories, or an empty string."""
    for advisory in advisories if isinstance(advisories, list) else []:
        if isinstance(advisory, dict):
            summary = advisory.get("summary")
            if isinstance(summary, str) and summary:
                return summary
    return ""


def _range_versions(version_range: Any) -> list[str]:
    """The fixed versions one affected range lists, once each."""
    versions: list[str] = []
    if not isinstance(version_range, dict):
        return versions
    for event in version_range.get("events") or []:
        version = event.get("fixed") if isinstance(event, dict) else None
        if isinstance(version, str) and version not in versions:
            versions.append(version)
    return versions


def _affected_versions(name: str, affected: Any) -> list[str]:
    """The fixed versions one affected entry lists for the scanned package, once each."""
    versions: list[str] = []
    if not isinstance(affected, dict) or affected.get("package", {}).get("name") != name:
        return versions
    for version_range in affected.get("ranges") or []:
        for version in _range_versions(version_range):
            if version not in versions:
                versions.append(version)
    return versions


def _fixed_versions(name: str, advisories: Any) -> list[str]:
    """The versions that fix the scanned package, once each, in report order."""
    fixed: list[str] = []
    for advisory in advisories if isinstance(advisories, list) else []:
        if not isinstance(advisory, dict):
            continue
        for affected in advisory.get("affected") or []:
            # An advisory can name other packages; only fixes for the scanned one count.
            for version in _affected_versions(name, affected):
                if version not in fixed:
                    fixed.append(version)
    return fixed


def _cwe_ids(advisories: Any) -> list[str]:
    """The CWE identifiers across the advisories, once each, in report order."""
    cwe: list[str] = []
    for advisory in advisories if isinstance(advisories, list) else []:
        if not isinstance(advisory, dict):
            continue
        specific = advisory.get("database_specific")
        if not isinstance(specific, dict):
            continue
        for item in _string_list(specific.get("cwe_ids")):
            if item not in cwe:
                cwe.append(item)
    return cwe


def _advisory_url(reference: Any) -> str | None:
    """The URL of one reference entry, or None when it is not a string."""
    if not isinstance(reference, dict):
        return None
    url = reference.get("url")
    return url if isinstance(url, str) else None


def _reference_urls(advisories: Any) -> list[str]:
    """The advisory reference URLs, once each, capped at MAX_OSV_REFERENCES."""
    references: list[str] = []
    for advisory in advisories if isinstance(advisories, list) else []:
        if not isinstance(advisory, dict):
            continue
        for reference in advisory.get("references") or []:
            url = _advisory_url(reference)
            if url is not None and url not in references and len(references) < MAX_OSV_REFERENCES:
                references.append(url)
    return references


def _osv_detail_parts(name: str, advisories: Any) -> dict:
    """The cached extras for one package and group: safe fields only, references capped."""
    return {
        "summary": _first_summary(advisories),
        "fixed": _fixed_versions(name, advisories),
        "cwe": _cwe_ids(advisories),
        "references": _reference_urls(advisories),
    }


def _osv_detail(number: int, public: dict, extras: dict) -> dict:
    """The cached detail: the summary fields plus the safe advisory extras."""
    return {"id": f"osv-{number}", **public, **extras}


SCANNER_ARGV = {
    "gitleaks": [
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
        # The trusted config in the image, never a repository's .gitleaks.toml.
        "--config",
        "/opt/veritriage/gitleaks.toml",
        # Keeps the repository root's .gitleaksignore out of the scan; gitleaks still honors one
        # beside the target, which _gitleaks_notes discloses.
        "--gitleaks-ignore-path",
        "/opt/veritriage",
        "--ignore-gitleaks-allow",
    ],
    "semgrep": [
        "semgrep",
        "scan",
        # The rules merged at build time into one file (sandbox/merge_rules.py).
        "--config",
        "/opt/veritriage/semgrep-rules.json",
        "--json",
        "--metrics=off",  # nothing about the scan leaves the machine
        "--disable-version-check",  # no network in the sandbox
        "--quiet",
        "--disable-nosem",
        "--x-ignore-semgrepignore-files",
        "--exclude=.git",  # Disabling ignores removes Semgrep's default exclusions too.
        "--max-target-bytes=0",  # The sandbox bounds memory and time instead of skipping files.
    ],
    "osv": [
        "osv-scanner",
        "scan",
        "source",
        "--offline",  # no network: the OSV database lives in the image
        "--verbosity",
        "error",  # stderr holds the real error, not progress lines
        "--format",
        "json",
        "-r",  # lockfiles in subdirectories too
        "--config",
        "/dev/null",  # An empty configuration overrides one beside each lockfile.
        "--no-ignore",
    ],
}
"""The commands for one sandbox path; ADR-006 options neutralize repository configuration."""


def _scanner_argv(scanner: str, target: str) -> list[str]:
    """The scanner command for `target`; no path can be read as an option after `--`."""
    return [*SCANNER_ARGV[scanner], "--", target]


def _read_report(
    runner: Runner,
    root: Path,
    argv: list[str],
    scanner: str,
    expect: Callable[[str, Any], list],
    ok_codes: tuple[int, ...] = (0,),
    hints: dict[int, str] | None = None,
) -> list:
    """Run a scanner in the sandbox and return its findings, or raise a ToolError with the fix."""
    try:
        outcome = runner.run(root.resolve(), argv)
    except ToolError as err:
        raise ToolError(f"{err}; try a narrower path") from None
    if hints and outcome.returncode in hints:
        raise ToolError(hints[outcome.returncode])
    if outcome.returncode not in ok_codes:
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


def _expect_results(scanner: str, report: Any) -> list:
    """Semgrep and OSV both wrap a list of records in a `results` field."""
    results = report.get("results") if isinstance(report, dict) else None
    if not isinstance(results, list) or not all(isinstance(finding, dict) for finding in results):
        raise ToolError(f"could not parse the {scanner} report")
    return results


def _osv_strings(values: Any) -> list[str]:
    """Advisory IDs and aliases are lists of strings, never nested advisory records."""
    if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
        raise ValueError
    return values


def _osv_group(group: dict) -> dict:
    """A group identifies one issue even when several databases report it."""
    ids = _osv_strings(group["ids"])
    severity = group.get("max_severity")
    if not ids or not isinstance(severity, str | None):
        raise ValueError
    return {
        "advisories": ids,
        "aliases": _osv_strings(group.get("aliases", [])),
        "max_severity": severity,
    }


def _osv_package(entry: dict) -> dict:
    """Keep only the package identity, not the raw vulnerabilities or advisory text."""
    package = entry["package"]
    identity = {
        "package": package["name"],
        "version": package["version"],
        "ecosystem": package["ecosystem"],
    }
    if not all(isinstance(value, str) and value for value in identity.values()):
        raise ValueError
    return identity


def _package_rows(entry: dict, file: str) -> list[tuple[dict, dict]]:
    """One package's rows: its identity and lockfile, one row per advisory group."""
    identity = _osv_package(entry)
    groups = entry["groups"]
    if not isinstance(groups, list) or not groups:
        raise ValueError
    rows = []
    for group in groups:
        public = {**identity, "file": file, **_osv_group(group)}
        # The detail gathers only this group's advisories, in report order.
        advisories = [
            advisory
            for advisory in entry.get("vulnerabilities") or []
            if isinstance(advisory, dict) and advisory.get("id") in public["advisories"]
        ]
        rows.append((public, _osv_detail_parts(identity["package"], advisories)))
    return rows


def _expect_osv(scanner: str, report: Any) -> list[tuple[dict, dict]]:
    """Flatten lockfiles, packages and advisory groups; each row carries its safe detail parts."""
    rows = []
    try:
        for result in _expect_results(scanner, report):
            path = result["source"]["path"]
            packages = result["packages"]
            if not isinstance(path, str) or not path or not isinstance(packages, list):
                raise ValueError
            file = path.removeprefix("/workspace/")
            for entry in packages:
                rows.extend(_package_rows(entry, file))
    except (KeyError, TypeError, ValueError):
        raise ToolError(f"could not parse the {scanner} report; check the scanner output") from None
    return rows


async def _read_finding(cache: dict, arguments: dict) -> types.CallToolResult:
    """One cached detail, or an error that names the scan to run."""
    scanner = arguments["scanner"]
    detail = cache.get(scanner, {}).get(arguments["finding_id"])
    if detail is not None:
        return _ok({"scanner": scanner, "finding": detail})
    tool = next(name for name, info in SCAN_TOOLS.items() if info["scanner"] == scanner)
    if scanner not in cache:
        return _error(f"no finding {arguments['finding_id']!r} cached; run {tool} first")
    return _error(
        f"no finding {arguments['finding_id']!r} in the last {tool} result; "
        "raise limit and scan again"
    )


def _scan_rows(cache: dict, params, report: list, limit: int) -> list:
    """The findings for one scan, and the safe details cached for read_finding."""
    rows = report[:limit]
    if params.name == "run_gitleaks":
        cache["gitleaks"] = {
            f"gitleaks-{n}": _gitleaks_detail(n, leak) for n, leak in enumerate(rows, start=1)
        }
        return [_gitleaks_finding(n, leak) for n, leak in enumerate(rows, start=1)]
    if params.name == "run_semgrep":
        cache["semgrep"] = {
            f"semgrep-{n}": _semgrep_detail(n, hit) for n, hit in enumerate(rows, start=1)
        }
        return [_semgrep_finding(n, hit) for n, hit in enumerate(rows, start=1)]
    cache["osv"] = {
        f"osv-{n}": _osv_detail(n, public, extras)
        for n, (public, extras) in enumerate(rows, start=1)
    }
    return [{"id": f"osv-{n}", **public} for n, (public, _extras) in enumerate(rows, start=1)]


async def _call_tool(root: Path, runner: Runner, cache: dict, params) -> types.CallToolResult:
    """The one tool dispatcher: validate first, then scan, and cache what was returned."""
    arguments = params.arguments or {}
    try:
        if params.name == "get_scan_capabilities":
            check_arguments(NO_ARGUMENTS_SCHEMA, arguments)
            return _ok(
                {
                    "default_limit": DEFAULT_LIMIT,
                    "max_limit": SCAN_SCHEMA["properties"]["limit"]["maximum"],
                    "tools": [{"tool": name, **info} for name, info in SCAN_TOOLS.items()],
                }
            )
        if params.name == "read_finding":
            check_arguments(READ_SCHEMA, arguments)
            return await _read_finding(cache, arguments)
        if params.name not in SCAN_TOOLS:
            return _error(f"unknown tool: {params.name}")
        check_arguments(SCAN_SCHEMA, arguments)  # 1. the rulebook
        path = arguments["path"]
        relative = "." if path == "." else confine(root, path)
        target = (Path("/workspace") / relative).as_posix()
        limit = arguments.get("limit", DEFAULT_LIMIT)
        scanner = SCAN_TOOLS[params.name]["scanner"]
        notes: list[str] = []
        argv = _scanner_argv(scanner, target)
        if params.name == "run_gitleaks":
            notes = _gitleaks_notes(root / relative)
            report = _read_report(runner, root, argv, scanner, _expect_gitleaks)
        elif params.name == "run_semgrep":
            report = _read_report(runner, root, argv, scanner, _expect_results)
        else:
            report = _read_report(
                runner,
                root,
                argv,
                scanner,
                _expect_osv,
                ok_codes=(0, 1),  # osv-scanner exits 1 when it finds vulnerabilities
                hints=OSV_HINTS,
            )
        # Inside the try: a malformed record must fail closed with an answer, not crash.
        findings = _scan_rows(cache, params, report, limit)
    except ToolError as err:
        return _error(str(err))
    except Exception:
        return _error("the scan failed unexpectedly; try again")
    return _scan_ok(scanner, path, len(report), findings, notes)


def build_server(root: Path, runner: Runner) -> Server:
    """The MCP server for the repository at `root`; every scan runs through `runner`."""
    # The per-session finding cache (ADR-004): the details of each scanner's latest successful
    # scan, at most `limit` (<= 50) per scanner. Only safe fields are stored, never secrets,
    # source lines or advisory markdown, and a failed scan leaves it as it was.
    cache: dict[str, dict[str, dict]] = {}

    async def list_tools(ctx, params):
        tools = [
            types.Tool(name=name, description=info["checks"], input_schema=SCAN_SCHEMA)
            for name, info in SCAN_TOOLS.items()
            if name != "run_semgrep"
        ]
        tools.append(
            types.Tool(
                name="get_scan_capabilities",
                description="List scanner checks, finding fields and limits without scanning.",
                input_schema=NO_ARGUMENTS_SCHEMA,
            )
        )
        tools.append(
            types.Tool(
                name="read_finding",
                description="Return one finding from the latest scan in full detail, from memory.",
                input_schema=READ_SCHEMA,
            )
        )
        return types.ListToolsResult(tools=tools)

    async def call_tool(ctx, params):
        return await _call_tool(root, runner, cache, params)

    return Server("veritriage", on_list_tools=list_tools, on_call_tool=call_tool)
