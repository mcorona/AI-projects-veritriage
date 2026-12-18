"""The MCP server's contract for its five tools (ADR-004).

The tests drive the server the way a real client does, through the SDK's in-process `Client`, so
they cover the tools and the protocol together without sockets. The sandbox is replaced by a
scripted runner; the canned scanner output has the exact shape the real scanners produced in the
sandbox (gitleaks 8.30.1 and semgrep 1.189.0 on 2026-12-16, osv-scanner 2.7.1 on 2026-12-17).

Every scan tool returns one text block holding JSON:

    {"scanner": ..., "path": ..., "total": <all findings>, "returned": <in this answer>,
     "findings": [...], "notes": [...]}

`notes` is empty unless the answer needs a caveat. Under ADR-006 the scanned repository cannot
configure the scanners: each argument list carries the flags that override the repository's own
configuration files and comments. The one input no flag overrides, a `.gitleaksignore` in the
directory gitleaks scans, is disclosed in `notes` instead.

`get_scan_capabilities` describes the scan tools without scanning. `read_finding` returns one
finding in full from the findings the latest successful scan of that scanner returned; the cache
belongs to one server, and a failed scan leaves it as it was. The detail adds fields, never a
secret or a source line.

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

SCAN_TOOLS = ("run_gitleaks", "run_semgrep", "run_osv_scan")
SCANNER = {"run_gitleaks": "gitleaks", "run_semgrep": "semgrep", "run_osv_scan": "osv"}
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
READ_SCHEMA = {
    "type": "object",
    "properties": {
        "scanner": {"type": "string", "enum": ["gitleaks", "semgrep", "osv"]},
        "finding_id": {"type": "string", "maxLength": 64},
    },
    "required": ["scanner", "finding_id"],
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
                "EndLine": index + 2,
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
                    "end": {"line": index + 3, "col": 40, "offset": 35},
                    "extra": {
                        "message": "Found 'subprocess' function with 'shell=True'.",
                        "severity": "ERROR",
                        # Source text can hold secrets; the server never returns it.
                        "lines": "SENTINEL-source-line",
                        "metadata": {
                            "cwe": ["CWE-78"],
                            "references": ["https://docs.python.org/3/library/subprocess.html"],
                        },
                    },
                }
                for index in range(count)
            ],
            "errors": [],
        }
    )


def osv_affected(ecosystem: str, name: str, fixed: str) -> dict:
    """One `affected` entry of an OSV record: the package, and the version that fixes it."""
    events = [{"introduced": "0"}, {"fixed": fixed}]
    return {
        "package": {"ecosystem": ecosystem, "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
    }


def osv_package(name: str, version: str, groups: list[list[str]], ecosystem: str = "PyPI") -> dict:
    """One vulnerable package as osv-scanner prints it: its advisories, then the same grouped."""
    advisories = [advisory for group in groups for advisory in group]
    return {
        "package": {
            "name": name,
            "version": version,
            "ecosystem": ecosystem,
            "purl": f"pkg:{ecosystem.lower()}/{name}@{version}",
        },
        "vulnerabilities": [
            {
                "id": advisory,
                "aliases": ["CVE-2019-10906"],
                "summary": f"Advisory {advisory} in {name}",
                # Long third-party markdown; the server never returns it.
                "details": "SENTINEL-advisory-details",
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"}
                ],
                "affected": [
                    # An advisory can name other packages too; only the scanned one counts.
                    osv_affected(ecosystem, f"{name}-rails", "9.9.9"),
                    osv_affected(ecosystem, name, "2.10.1"),
                ],
                "database_specific": {"cwe_ids": ["CWE-693"], "severity": "HIGH"},
                "references": [
                    {"type": "ADVISORY", "url": f"https://osv.dev/vulnerability/{advisory}"}
                ],
                "modified": "2026-10-17T02:55:38Z",
                "published": "2019-04-10T14:30:13Z",
                "schema_version": "1.9.0",
            }
            for advisory in advisories
        ],
        "groups": [
            {"ids": group, "aliases": [*group, "CVE-2019-10906"], "max_severity": "8.6"}
            for group in groups
        ],
    }


def osv_document(results: list[dict]) -> str:
    """osv-scanner --format json output, as the sandbox prints it."""
    config = {"licenses": {"summary": False, "allowlist": None}}
    return json.dumps({"results": results, "experimental_config": config})


def osv_report(count: int) -> str:
    """One lockfile with `count` vulnerable packages; clean packages never appear in the report."""
    packages = [
        osv_package(f"package-{index}", "1.0.0", [[f"GHSA-test-{index:04d}"]])
        for index in range(count)
    ]
    source = {"path": "/workspace/app/requirements.txt", "type": "lockfile"}
    return osv_document([{"source": source, "packages": packages}] if packages else [])


def osv_two_lockfiles_report() -> str:
    """Two lockfiles; jinja2 has two advisory groups, and the first is listed under two IDs."""
    jinja2 = osv_package(
        "jinja2", "2.10", [["PYSEC-2019-217", "GHSA-462w-v97r-4m45"], ["GHSA-g3rq-g295-4j3m"]]
    )
    # PYSEC records carry no summary, severity or database_specific, as in the real database.
    for vulnerability in jinja2["vulnerabilities"]:
        if vulnerability["id"].startswith("PYSEC"):
            for field in ("summary", "severity", "database_specific"):
                del vulnerability[field]
    lodash = osv_package("lodash", "4.17.20", [["GHSA-35jh-r3h4-6jhm"]], ecosystem="npm")
    return osv_document(
        [
            {
                "source": {"path": "/workspace/requirements.txt", "type": "lockfile"},
                "packages": [jinja2],
            },
            {
                "source": {"path": "/workspace/web/package-lock.json", "type": "lockfile"},
                "packages": [lodash],
            },
        ]
    )


REPORTS = {
    "run_gitleaks": gitleaks_report,
    "run_semgrep": semgrep_report,
    "run_osv_scan": osv_report,
}


async def call(root: Path, runner: ScriptedRunner, tool: str, arguments: dict):
    async with Client(build_server(root, runner)) as client:
        return await client.call_tool(tool, arguments)


async def calls(root: Path, runner: ScriptedRunner, *steps: tuple[str, dict]) -> list:
    """Several tool calls against one server, so its finding cache carries from call to call."""
    async with Client(build_server(root, runner)) as client:
        return [await client.call_tool(tool, arguments) for tool, arguments in steps]


def read(scanner: str, finding_id: str) -> tuple[str, dict]:
    return "read_finding", {"scanner": scanner, "finding_id": finding_id}


def text_of(result) -> str:
    return "".join(block.text for block in result.content)


def payload(result) -> dict:
    assert not result.is_error, text_of(result)
    return json.loads(text_of(result))


def options(argv: list[str]) -> list[str]:
    """The arguments before the final `--`, the only place where an option is read as one."""
    assert argv[-2] == "--", argv
    return argv[:-2]


# --- The tool list ------------------------------------------------------------------------------


async def test_the_server_lists_the_five_tools_with_strict_schemas(tmp_path):
    async with Client(build_server(tmp_path, ScriptedRunner())) as client:
        listed = {tool.name: tool for tool in (await client.list_tools()).tools}

    assert set(listed) == {*SCAN_TOOLS, "get_scan_capabilities", "read_finding"}
    for name in SCAN_TOOLS:
        assert listed[name].input_schema == SCAN_SCHEMA
    assert listed["get_scan_capabilities"].input_schema == NO_ARGUMENTS_SCHEMA
    assert listed["read_finding"].input_schema == READ_SCHEMA
    assert all(tool.description for tool in listed.values())  # the model routes on them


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
        "notes": [],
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
        "notes": [],
    }


async def test_run_semgrep_never_returns_source_lines(tmp_path):
    runner = ScriptedRunner(Outcome(0, semgrep_report(3), ""))

    result = await call(tmp_path, runner, "run_semgrep", {"path": "app"})

    assert "SENTINEL-source-line" not in text_of(result)


# --- run_osv_scan -------------------------------------------------------------------------------


async def test_run_osv_scan_scans_the_path_offline_in_the_sandbox(tmp_path):
    runner = ScriptedRunner(Outcome(0, osv_report(0), ""))

    await call(tmp_path, runner, "run_osv_scan", {"path": "app"})

    repo, argv = runner.calls[0]
    assert repo == tmp_path.resolve()
    assert argv[:3] == ["osv-scanner", "scan", "source"]
    assert "--offline" in argv  # the vendored database; nothing reaches for the network
    assert argv[argv.index("--verbosity") + 1] == "error"  # stderr holds the error, not progress
    assert argv[argv.index("--format") + 1] == "json"
    assert "-r" in argv  # lockfiles in subdirectories too
    assert argv[-2:] == ["--", "/workspace/app"]


async def test_run_osv_scan_returns_findings_with_repository_relative_lockfiles(tmp_path):
    runner = ScriptedRunner(Outcome(1, osv_report(1), ""))  # osv-scanner exits 1 on findings

    result = payload(await call(tmp_path, runner, "run_osv_scan", {"path": "app"}))

    assert result == {
        "scanner": "osv",
        "path": "app",
        "total": 1,
        "returned": 1,
        "findings": [
            {
                "id": "osv-1",
                "package": "package-0",
                "version": "1.0.0",
                "ecosystem": "PyPI",
                "file": "app/requirements.txt",
                "advisories": ["GHSA-test-0000"],
                "aliases": ["GHSA-test-0000", "CVE-2019-10906"],
                "max_severity": "8.6",
            }
        ],
        "notes": [],
    }


async def test_run_osv_scan_returns_one_finding_per_package_and_advisory_group(tmp_path):
    runner = ScriptedRunner(Outcome(1, osv_two_lockfiles_report(), ""))

    result = payload(await call(tmp_path, runner, "run_osv_scan", {"path": "."}))

    assert result["total"] == 3
    assert [(f["id"], f["package"], f["file"], f["advisories"]) for f in result["findings"]] == [
        ("osv-1", "jinja2", "requirements.txt", ["PYSEC-2019-217", "GHSA-462w-v97r-4m45"]),
        ("osv-2", "jinja2", "requirements.txt", ["GHSA-g3rq-g295-4j3m"]),
        ("osv-3", "lodash", "web/package-lock.json", ["GHSA-35jh-r3h4-6jhm"]),
    ]


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("groups", {}),
        ("groups", []),
        ("groups", [{"ids": ["GHSA-test-0000"], "aliases": [{"details": "SENTINEL"}]}]),
        ("groups", [{"ids": ["GHSA-test-0000"], "max_severity": {"details": "SENTINEL"}}]),
        ("package", {"name": {"details": "SENTINEL"}, "version": "1", "ecosystem": "PyPI"}),
    ],
)
async def test_osv_rejects_malformed_packages_past_the_limit(tmp_path, field, invalid):
    report = json.loads(osv_report(2))
    report["results"][0]["packages"][1][field] = invalid
    runner = ScriptedRunner(Outcome(1, json.dumps(report), ""))

    result = await call(tmp_path, runner, "run_osv_scan", {"path": "app", "limit": 1})

    assert result.is_error
    assert "could not parse" in text_of(result)
    assert "SENTINEL" not in text_of(result)


async def test_run_osv_scan_keeps_unscored_groups_without_aliases(tmp_path):
    report = json.loads(osv_report(1))
    report["results"][0]["packages"][0]["groups"] = [{"ids": ["GHSA-test-0000"]}]
    runner = ScriptedRunner(Outcome(1, json.dumps(report), ""))

    result = payload(await call(tmp_path, runner, "run_osv_scan", {"path": "app"}))

    assert result["returned"] == 1
    finding = result["findings"][0]
    assert finding["advisories"] == ["GHSA-test-0000"]
    assert finding["aliases"] == []
    assert finding["max_severity"] is None


async def test_run_osv_scan_rejects_an_empty_lockfile_path(tmp_path):
    report = json.loads(osv_report(1))
    report["results"][0]["source"]["path"] = ""
    runner = ScriptedRunner(Outcome(1, json.dumps(report), ""))

    result = await call(tmp_path, runner, "run_osv_scan", {"path": "app"})

    assert result.is_error
    assert "could not parse" in text_of(result)


async def test_run_osv_scan_with_no_known_vulnerabilities_says_so(tmp_path):
    runner = ScriptedRunner(Outcome(0, osv_report(0), ""))

    result = payload(await call(tmp_path, runner, "run_osv_scan", {"path": "app"}))

    assert (result["total"], result["returned"], result["findings"]) == (0, 0, [])


async def test_run_osv_scan_without_a_lockfile_says_what_it_can_read(tmp_path):
    stderr = "No package sources found, --help for usage information."
    runner = ScriptedRunner(Outcome(128, "", stderr))

    result = await call(tmp_path, runner, "run_osv_scan", {"path": "src"})

    assert result.is_error
    assert "lockfile" in text_of(result)  # what it needs, so the model can pick another path
    assert "--help" not in text_of(result)  # advice for a person at a terminal, not the model


async def test_run_osv_scan_never_returns_the_long_advisory_text(tmp_path):
    runner = ScriptedRunner(Outcome(1, osv_report(3), ""))

    scan, detail = await calls(
        tmp_path, runner, ("run_osv_scan", {"path": "app"}), read("osv", "osv-1")
    )

    assert payload(scan)["total"] == 3  # both calls succeed, so the check below means something
    assert payload(detail)["finding"]["id"] == "osv-1"
    assert "SENTINEL-advisory-details" not in text_of(scan) + text_of(detail)


# --- All three scan tools -----------------------------------------------------------------------


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_findings_are_capped_at_20_by_default_and_at_limit_when_given(tmp_path, tool):
    runner = ScriptedRunner(Outcome(0, REPORTS[tool](30), ""))

    default = payload(await call(tmp_path, runner, tool, {"path": "app"}))
    limited = payload(await call(tmp_path, runner, tool, {"path": "app", "limit": 5}))

    assert (default["total"], default["returned"], len(default["findings"])) == (30, 20, 20)
    assert (limited["total"], limited["returned"], len(limited["findings"])) == (30, 5, 5)
    assert [f["id"] for f in limited["findings"]] == [f"{SCANNER[tool]}-{n}" for n in range(1, 6)]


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


# --- ADR-006: the scanned repository cannot configure the scanners ------------------------------


async def test_run_gitleaks_ignores_the_repositorys_rules_ignore_file_and_allow_comments(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(0), ""))

    await call(tmp_path, runner, "run_gitleaks", {"path": "app"})

    argv = options(runner.calls[0][1])
    # The trusted config in the image, never a .gitleaks.toml from the repository.
    assert argv[argv.index("--config") + 1] == "/opt/veritriage/gitleaks.toml"
    # A directory the repository cannot write, so its root .gitleaksignore is never read.
    assert argv[argv.index("--gitleaks-ignore-path") + 1] == "/opt/veritriage"
    assert "--ignore-gitleaks-allow" in argv  # gitleaks:allow comments hide nothing


async def test_run_semgrep_ignores_nosemgrep_comments_semgrepignore_files_and_file_size(tmp_path):
    runner = ScriptedRunner(Outcome(0, semgrep_report(0), ""))

    await call(tmp_path, runner, "run_semgrep", {"path": "app"})

    argv = options(runner.calls[0][1])
    assert "--disable-nosem" in argv  # nosemgrep comments hide nothing
    assert "--x-ignore-semgrepignore-files" in argv  # neither does any .semgrepignore
    assert "--exclude=.git" in argv  # git's own files stay out once the default ignores are gone
    assert "--max-target-bytes=0" in argv  # no file is too large; the sandbox bounds the scan


async def test_run_osv_scan_ignores_the_repositorys_osv_config_and_gitignore(tmp_path):
    runner = ScriptedRunner(Outcome(0, osv_report(0), ""))

    await call(tmp_path, runner, "run_osv_scan", {"path": "app"})

    argv = options(runner.calls[0][1])
    assert argv[argv.index("--config") + 1] == "/dev/null"  # every osv-scanner.toml is overridden
    assert "--no-ignore" in argv  # a .gitignore cannot hide a lockfile


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_a_scan_with_nothing_to_disclose_has_no_notes(tmp_path, tool):
    runner = ScriptedRunner(Outcome(0, REPORTS[tool](0), ""))

    result = payload(await call(tmp_path, runner, tool, {"path": "app"}))

    assert result["notes"] == []


@pytest.mark.parametrize("path", [".", "app"])
async def test_run_gitleaks_notes_a_gitleaksignore_in_the_scanned_directory(tmp_path, path):
    target = tmp_path / path
    target.mkdir(exist_ok=True)
    (target / ".gitleaksignore").write_text("fingerprint-of-a-hidden-leak\n")
    runner = ScriptedRunner(Outcome(0, gitleaks_report(1), ""))

    result = payload(await call(tmp_path, runner, "run_gitleaks", {"path": path}))

    assert len(runner.calls) == 1  # the scan still runs
    assert result["returned"] == 1  # and its findings still come back
    [note] = result["notes"]
    assert ".gitleaksignore" in note  # what the model must know about
    assert "incomplete" in note  # what it means for this result


async def test_run_gitleaks_has_no_note_for_a_gitleaksignore_below_the_scanned_directory(tmp_path):
    below = tmp_path / "app" / "lib"
    below.mkdir(parents=True)
    (below / ".gitleaksignore").write_text("fingerprint-of-a-hidden-leak\n")
    runner = ScriptedRunner(Outcome(0, gitleaks_report(1), ""))

    result = payload(await call(tmp_path, runner, "run_gitleaks", {"path": "app"}))

    assert result["notes"] == []  # gitleaks honors only the scanned directory's own file


@pytest.mark.parametrize("tool", ["run_semgrep", "run_osv_scan"])
async def test_only_run_gitleaks_notes_a_gitleaksignore(tmp_path, tool):
    (tmp_path / ".gitleaksignore").write_text("fingerprint-of-a-hidden-leak\n")
    runner = ScriptedRunner(Outcome(0, REPORTS[tool](0), ""))

    result = payload(await call(tmp_path, runner, tool, {"path": "."}))

    assert result["notes"] == []


@pytest.mark.parametrize("kind", ["directory", "unreadable file"])
async def test_the_gitleaksignore_note_never_reads_the_file(tmp_path, kind):
    ignore_file = tmp_path / "app" / ".gitleaksignore"
    ignore_file.parent.mkdir()
    if kind == "directory":
        ignore_file.mkdir()
    else:
        ignore_file.write_text("fingerprint-of-a-hidden-leak\n")
        ignore_file.chmod(0)
    runner = ScriptedRunner(Outcome(0, gitleaks_report(1), ""))

    result = payload(await call(tmp_path, runner, "run_gitleaks", {"path": "app"}))

    [note] = result["notes"]
    assert ".gitleaksignore" in note


async def test_a_dangling_gitleaksignore_still_triggers_a_warning(tmp_path):
    (tmp_path / ".gitleaksignore").symlink_to("missing")
    runner = ScriptedRunner()

    answer = payload(await call(tmp_path, runner, "run_gitleaks", {"path": "."}))

    [note] = answer["notes"]
    assert ".gitleaksignore" in note and "incomplete" in note
    assert "missing" not in note


@pytest.mark.parametrize("target", ["app", "app/main.py"])
async def test_an_ignore_file_above_the_target_needs_no_warning(tmp_path, target):
    (tmp_path / ".gitleaksignore").touch()
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").touch()
    runner = ScriptedRunner()

    answer = payload(await call(tmp_path, runner, "run_gitleaks", {"path": target}))

    assert answer["notes"] == []
    assert runner.calls[0][1][-2:] == ["--", f"/workspace/{target}"]


async def test_an_inaccessible_ignore_check_is_not_a_clean_scan(tmp_path, monkeypatch):
    original = Path.lstat

    def deny_ignore_check(path):
        if path.name == ".gitleaksignore":
            raise PermissionError("private host path")
        return original(path)

    monkeypatch.setattr(Path, "lstat", deny_ignore_check)
    runner = ScriptedRunner()

    result = await call(tmp_path, runner, "run_gitleaks", {"path": "."})

    assert result.is_error
    assert ".gitleaksignore" in text_of(result)
    assert "private host path" not in text_of(result)
    assert runner.calls == []


async def test_a_path_outside_the_repository_is_refused_before_any_gitleaksignore_check(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".gitleaksignore").write_text("fingerprint-of-a-hidden-leak\n")
    runner = ScriptedRunner()

    result = await call(root, runner, "run_gitleaks", {"path": "../outside"})

    assert result.is_error
    assert "'..'" in text_of(result)
    assert ".gitleaksignore" not in text_of(result)  # nothing outside the repository is examined
    assert runner.calls == []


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
    assert f"{SCANNER[tool]} failed" in text_of(result)
    assert "Invalid scanning root" in text_of(result)


@pytest.mark.parametrize("tool", ("run_gitleaks", "run_semgrep"))
async def test_exit_1_is_a_failure_for_scanners_that_do_not_use_it_for_findings(tmp_path, tool):
    # Only osv-scanner exits 1 on findings; the others are told to exit 0 (gitleaks --exit-code 0,
    # semgrep without --error), so a 1 from them is a real failure, never a clean report.
    runner = ScriptedRunner(Outcome(1, REPORTS[tool](0), "fatal: something broke"))

    result = await call(tmp_path, runner, tool, {"path": "app"})

    assert result.is_error
    assert f"{SCANNER[tool]} failed" in text_of(result)


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_a_flood_of_stderr_cannot_flood_the_context(tmp_path, tool):
    runner = ScriptedRunner(Outcome(2, "", "E" * 100_000))

    result = await call(tmp_path, runner, tool, {"path": "app"})

    assert result.is_error
    assert f"{SCANNER[tool]} failed" in text_of(result)  # the scanner's own failure, cut short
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


@pytest.mark.parametrize("tool", ("run_gitleaks", "run_semgrep"))
async def test_a_malformed_scanner_record_is_an_error_answer_not_a_crash(tmp_path, tool):
    report = json.loads(REPORTS[tool](1))
    records = report if tool == "run_gitleaks" else report["results"]
    del records[0]["RuleID" if tool == "run_gitleaks" else "check_id"]
    runner = ScriptedRunner(Outcome(0, json.dumps(report), ""))

    result = await call(tmp_path, runner, tool, {"path": "app"})

    assert result.is_error  # an answer the model can act on, not an SDK-level failure
    assert "failed unexpectedly" in text_of(result)


# --- get_scan_capabilities: a static description, so the model can route ------------------------


async def test_get_scan_capabilities_describes_each_scan_tool_without_the_sandbox(tmp_path):
    runner = ScriptedRunner()

    result = payload(await call(tmp_path, runner, "get_scan_capabilities", {}))

    assert (result["default_limit"], result["max_limit"]) == (20, 50)
    described = {entry["tool"]: entry for entry in result["tools"]}
    assert set(described) == set(SCAN_TOOLS)
    for tool, entry in described.items():
        assert entry["scanner"] == SCANNER[tool]
        assert entry["checks"]  # what it finds
        assert entry["limits"]  # what it cannot see
    assert runner.calls == []  # a description, not a scan


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_get_scan_capabilities_names_the_fields_each_finding_really_has(tmp_path, tool):
    runner = ScriptedRunner(Outcome(0, REPORTS[tool](1), ""))

    capabilities, scan = await calls(
        tmp_path, runner, ("get_scan_capabilities", {}), (tool, {"path": "app"})
    )

    entry = next(e for e in payload(capabilities)["tools"] if e["tool"] == tool)
    assert entry["finding_fields"] == list(payload(scan)["findings"][0])


async def test_get_scan_capabilities_says_which_ecosystems_osv_can_read(tmp_path):
    result = payload(await call(tmp_path, ScriptedRunner(), "get_scan_capabilities", {}))

    osv = next(entry for entry in result["tools"] if entry["tool"] == "run_osv_scan")
    assert "PyPI" in osv["limits"]
    assert "npm" in osv["limits"]


async def test_get_scan_capabilities_takes_no_arguments(tmp_path):
    result = await call(tmp_path, ScriptedRunner(), "get_scan_capabilities", {"path": "app"})

    assert result.is_error
    assert "unknown argument" in text_of(result)


# --- read_finding: one finding in full, from the findings the latest scan returned --------------


async def test_read_finding_returns_a_gitleaks_finding_in_full_without_the_secret(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(2), ""))

    _, result = await calls(
        tmp_path, runner, ("run_gitleaks", {"path": "app"}), read("gitleaks", "gitleaks-2")
    )

    assert payload(result) == {
        "scanner": "gitleaks",
        "finding": {
            "id": "gitleaks-2",
            "rule": "generic-api-key",
            "file": "app/settings_1.py",
            "line": 2,
            "description": "Detected a Generic API Key.",
            "end_line": 3,
            "entropy": 4.79,  # how random the match is: a hint that the secret is real
        },
    }
    assert "SENTINEL-raw" not in text_of(result)
    assert len(runner.calls) == 1  # the detail comes from memory, not from a second scan


async def test_read_finding_returns_a_semgrep_finding_in_full_without_source_lines(tmp_path):
    runner = ScriptedRunner(Outcome(0, semgrep_report(1), ""))

    _, result = await calls(
        tmp_path, runner, ("run_semgrep", {"path": "app"}), read("semgrep", "semgrep-1")
    )

    assert payload(result) == {
        "scanner": "semgrep",
        "finding": {
            "id": "semgrep-1",
            "rule": "python.lang.security.audit.subprocess-shell-true",
            "file": "app/views_0.py",
            "line": 1,
            "severity": "ERROR",
            "message": "Found 'subprocess' function with 'shell=True'.",
            "end_line": 3,
            "cwe": ["CWE-78"],
            "references": ["https://docs.python.org/3/library/subprocess.html"],
        },
    }
    assert "SENTINEL-source-line" not in text_of(result)


async def test_read_finding_gives_empty_lists_for_a_rule_without_metadata(tmp_path):
    report = json.loads(semgrep_report(1))
    del report["results"][0]["extra"]["metadata"]
    runner = ScriptedRunner(Outcome(0, json.dumps(report), ""))

    _, result = await calls(
        tmp_path, runner, ("run_semgrep", {"path": "app"}), read("semgrep", "semgrep-1")
    )

    finding = payload(result)["finding"]
    assert (finding["cwe"], finding["references"]) == ([], [])


async def test_read_finding_returns_an_osv_finding_with_its_whole_advisory_group(tmp_path):
    runner = ScriptedRunner(Outcome(1, osv_two_lockfiles_report(), ""))

    _, result = await calls(tmp_path, runner, ("run_osv_scan", {"path": "."}), read("osv", "osv-1"))

    assert payload(result) == {
        "scanner": "osv",
        "finding": {
            "id": "osv-1",
            "package": "jinja2",
            "version": "2.10",
            "ecosystem": "PyPI",
            "file": "requirements.txt",
            "advisories": ["PYSEC-2019-217", "GHSA-462w-v97r-4m45"],
            "aliases": ["PYSEC-2019-217", "GHSA-462w-v97r-4m45", "CVE-2019-10906"],
            "max_severity": "8.6",
            # The detail gathers the group's advisories: each value once, in the order they
            # appear. PYSEC has no summary or CWE, so they come from the GHSA record.
            "summary": "Advisory GHSA-462w-v97r-4m45 in jinja2",
            "fixed": ["2.10.1"],  # for jinja2 only, never for jinja2-rails
            "cwe": ["CWE-693"],
            "references": [
                "https://osv.dev/vulnerability/PYSEC-2019-217",
                "https://osv.dev/vulnerability/GHSA-462w-v97r-4m45",
            ],
        },
    }


async def test_read_finding_ignores_a_non_string_osv_summary(tmp_path):
    report = json.loads(osv_report(1))
    report["results"][0]["packages"][0]["vulnerabilities"][0]["summary"] = {"details": "SENTINEL"}
    runner = ScriptedRunner(Outcome(1, json.dumps(report), ""))

    _, result = await calls(
        tmp_path, runner, ("run_osv_scan", {"path": "app"}), read("osv", "osv-1")
    )

    assert payload(result)["finding"]["summary"] == ""
    assert "SENTINEL" not in text_of(result)


async def test_read_finding_skips_non_string_and_repeated_osv_references(tmp_path):
    report = json.loads(osv_report(1))
    advisory = report["results"][0]["packages"][0]["vulnerabilities"][0]
    advisory["references"] = [
        {"type": "WEB", "url": "https://osv.dev/first"},
        {"type": "WEB", "url": "https://osv.dev/first"},  # a repeat, kept once
        "not a reference entry",
        {"type": "WEB", "url": {"details": "SENTINEL"}},  # not a string, dropped
        {"type": "WEB", "url": "https://osv.dev/second"},
    ]
    runner = ScriptedRunner(Outcome(1, json.dumps(report), ""))

    _, result = await calls(
        tmp_path, runner, ("run_osv_scan", {"path": "app"}), read("osv", "osv-1")
    )

    assert payload(result)["finding"]["references"] == [
        "https://osv.dev/first",
        "https://osv.dev/second",
    ]
    assert "SENTINEL" not in text_of(result)


async def test_read_finding_gives_an_empty_summary_when_no_advisory_has_one(tmp_path):
    report = json.loads(osv_report(1))
    del report["results"][0]["packages"][0]["vulnerabilities"][0]["summary"]
    runner = ScriptedRunner(Outcome(1, json.dumps(report), ""))

    _, result = await calls(
        tmp_path, runner, ("run_osv_scan", {"path": "app"}), read("osv", "osv-1")
    )

    assert payload(result)["finding"]["summary"] == ""


async def test_read_finding_keeps_at_most_five_osv_references(tmp_path):
    report = json.loads(osv_report(1))
    advisory = report["results"][0]["packages"][0]["vulnerabilities"][0]
    advisory["references"] = [{"type": "WEB", "url": f"https://osv.dev/{n}"} for n in range(7)]
    runner = ScriptedRunner(Outcome(1, json.dumps(report), ""))

    _, result = await calls(
        tmp_path, runner, ("run_osv_scan", {"path": "app"}), read("osv", "osv-1")
    )

    assert payload(result)["finding"]["references"] == [f"https://osv.dev/{n}" for n in range(5)]


@pytest.mark.parametrize("tool", SCAN_TOOLS)
async def test_read_finding_before_any_scan_says_which_scan_to_run(tmp_path, tool):
    runner = ScriptedRunner()

    result = await call(tmp_path, runner, *read(SCANNER[tool], f"{SCANNER[tool]}-1"))

    assert result.is_error
    assert "no finding" in text_of(result)
    assert tool in text_of(result)  # what to do next
    assert runner.calls == []


async def test_read_finding_only_knows_the_findings_the_scan_returned(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(30), ""))

    _, result = await calls(
        tmp_path,
        runner,
        ("run_gitleaks", {"path": "app", "limit": 5}),
        read("gitleaks", "gitleaks-6"),
    )

    assert result.is_error
    assert "no finding" in text_of(result)
    assert "limit" in text_of(result)  # the fix: scan again with a larger limit


async def test_a_new_scan_replaces_that_scanners_findings(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(3), ""))

    async with Client(build_server(tmp_path, runner)) as client:
        await client.call_tool("run_gitleaks", {"path": "app"})
        runner.outcome = Outcome(0, gitleaks_report(1), "")
        await client.call_tool("run_gitleaks", {"path": "app"})
        gone = await client.call_tool(*read("gitleaks", "gitleaks-3"))

    assert gone.is_error
    assert "no finding" in text_of(gone)


async def test_a_failed_scan_leaves_the_previous_findings_readable(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(2), ""))

    async with Client(build_server(tmp_path, runner)) as client:
        await client.call_tool("run_gitleaks", {"path": "app"})
        runner.outcome = Outcome(2, "", "Invalid scanning root: /workspace/missing")
        failed = await client.call_tool("run_gitleaks", {"path": "missing"})
        kept = await client.call_tool(*read("gitleaks", "gitleaks-2"))

    assert failed.is_error
    assert payload(kept)["finding"]["file"] == "app/settings_1.py"


async def test_each_scanner_keeps_its_own_findings(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(1), ""))

    async with Client(build_server(tmp_path, runner)) as client:
        await client.call_tool("run_gitleaks", {"path": "app"})
        runner.outcome = Outcome(0, semgrep_report(1), "")
        await client.call_tool("run_semgrep", {"path": "app"})
        leak = await client.call_tool(*read("gitleaks", "gitleaks-1"))
        crossed = await client.call_tool(*read("semgrep", "gitleaks-1"))

    assert payload(leak)["finding"]["rule"] == "generic-api-key"  # semgrep did not wipe it
    assert crossed.is_error


async def test_each_server_has_its_own_cache(tmp_path):
    runner = ScriptedRunner(Outcome(0, gitleaks_report(1), ""))

    await call(tmp_path, runner, "run_gitleaks", {"path": "app"})  # one server
    result = await call(tmp_path, runner, *read("gitleaks", "gitleaks-1"))  # a new one

    assert result.is_error  # one session's findings never show up in another's
    assert "no finding" in text_of(result)


@pytest.mark.parametrize(
    ("arguments", "rule"),
    [
        ({"scanner": "trivy", "finding_id": "trivy-1"}, "must be one of"),
        ({"scanner": "gitleaks"}, "missing required"),
        ({"finding_id": "gitleaks-1"}, "missing required"),
        ({"scanner": "gitleaks", "finding_id": "x" * 65}, "longer than 64"),
        ({"scanner": "gitleaks", "finding_id": 1}, "must be a string"),
        ({"scanner": "gitleaks", "finding_id": "gitleaks-1", "path": "app"}, "unknown argument"),
    ],
)
async def test_read_finding_refuses_invalid_arguments(tmp_path, arguments, rule):
    runner = ScriptedRunner()

    result = await call(tmp_path, runner, "read_finding", arguments)

    assert result.is_error
    assert rule in text_of(result)
    assert runner.calls == []
