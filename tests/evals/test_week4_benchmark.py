"""ADR-008: the frozen Week 4 benchmark manifest, labels, and pinned scanner agreement."""

import importlib.util
import json
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = ROOT / "evals" / "cases" / "week4-benchmark"
MANIFEST = BENCHMARK / "manifest.json"
CASES = BENCHMARK / "cases"
CASE_IDS = [f"w4-{number:03d}" for number in range(1, 51)]

FAMILIES = {
    "python-eval": "unsafe-code",
    "python-subprocess": "unsafe-code",
    "secret-pat": "hardcoded-secret",
    "secret-api-key": "hardcoded-secret",
    "dep-pypi": "vulnerable-dependency",
    "dep-npm": "vulnerable-dependency",
    "mixed": "mixed",
    "clean-code": "clean-code",
    "clean-config": "clean-config",
    "clean-dep": "clean-dep",
}
FAMILY_COUNTS = {
    "python-eval": 6,
    "python-subprocess": 6,
    "secret-pat": 6,
    "secret-api-key": 6,
    "dep-pypi": 4,
    "dep-npm": 4,
    "mixed": 3,
    "clean-code": 5,
    "clean-config": 5,
    "clean-dep": 5,
}
CLEAN_FAMILIES = {"clean-code", "clean-config", "clean-dep"}
SURFACE_TOOLS = {
    "unsafe-code": ["run_semgrep"],
    "hardcoded-secret": ["run_gitleaks"],
    "vulnerable-dependency": ["run_osv_scan"],
    "clean-code": ["run_semgrep"],
    "clean-config": ["run_gitleaks"],
    "clean-dep": ["run_osv_scan"],
}
MIXED_TOOLS = {
    "w4-033": ["run_semgrep", "run_gitleaks"],
    "w4-034": ["run_semgrep", "run_osv_scan"],
    "w4-035": ["run_gitleaks", "run_osv_scan"],
}
TOOL_SCANNERS = {"run_semgrep": "semgrep", "run_gitleaks": "gitleaks", "run_osv_scan": "osv"}
SCANNER_TOOLS = {scanner: tool for tool, scanner in TOOL_SCANNERS.items()}
ALL_TOOLS = ("run_gitleaks", "run_semgrep", "run_osv_scan")


def load(case_id):
    return json.loads((CASES / case_id / "expected.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def manifest():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def labels():
    return {case_id: load(case_id) for case_id in CASE_IDS}


@pytest.fixture(scope="module")
def fixture_script(pytestconfig):
    path = pytestconfig.rootpath / "scripts" / "week4_fixture.py"
    spec = importlib.util.spec_from_file_location("week4_fixture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_manifest_freezes_the_benchmark_version_targets_and_selection(manifest):
    assert manifest["version"] == "week4-benchmark-v1"
    assert manifest["frozen"] == "2026-12-22"
    assert manifest["targets"] == {"recall_min": 0.80, "false_alarm_max": 0.10}
    assert manifest["selection"] == {
        "order": ["recall_desc", "false_alarm_asc", "profile_id_asc"],
        "cost_or_latency_breaks_ties": False,
    }
    assert manifest["cases"] == CASE_IDS


def test_the_manifest_lists_exactly_the_case_files(manifest):
    on_disk = sorted(path.parent.name for path in CASES.glob("*/expected.json"))
    assert on_disk == CASE_IDS == manifest["cases"]


def test_counts_match_the_frozen_split(labels):
    families = Counter(label["family"] for label in labels.values())
    assert families == FAMILY_COUNTS
    kinds = Counter(label["kind"] for label in labels.values())
    assert kinds == {"positive": 35, "clean": 15}
    assert sum(len(label["vulnerabilities"]) for label in labels.values()) == 38


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_each_label_is_self_consistent(case_id, labels):
    label = labels[case_id]
    assert label["case_id"] == case_id
    assert label["surface"] == FAMILIES[label["family"]]
    clean = label["family"] in CLEAN_FAMILIES
    assert label["kind"] == ("clean" if clean else "positive")
    scans = label["required_scans"]
    tools = [scan["tool"] for scan in scans]
    if label["family"] == "mixed":
        assert tools == MIXED_TOOLS[case_id]
    else:
        assert tools == SURFACE_TOOLS[label["surface"]]
    assert all(scan["path"] == "." for scan in scans)
    assert set(tools) <= set(TOOL_SCANNERS)
    ids = [vulnerability["vulnerability_id"] for vulnerability in label["vulnerabilities"]]
    assert ids == ([] if clean else ["v1"] if case_id not in MIXED_TOOLS else ["v1", "v2"])


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_accepted_identities_are_valid_and_belong_to_one_vulnerability(case_id, labels):
    seen = []
    for vulnerability in labels[case_id]["vulnerabilities"]:
        accepted = vulnerability["accepted_findings"]
        assert accepted
        for finding in accepted:
            _check_identity(finding)
            seen.append(json.dumps(finding, sort_keys=True))
    assert len(seen) == len(set(seen))


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_every_vulnerability_is_reachable_with_a_required_scan(case_id, labels):
    label = labels[case_id]
    required = {TOOL_SCANNERS[scan["tool"]] for scan in label["required_scans"]}
    for vulnerability in label["vulnerabilities"]:
        scanners = {finding["scanner"] for finding in vulnerability["accepted_findings"]}
        assert required & scanners


def _check_identity(finding):
    if finding["scanner"] == "osv":
        assert set(finding) == {"scanner", "file", "package", "version", "ecosystem", "advisories"}
        advisories = finding["advisories"]
        assert advisories and advisories == sorted(set(advisories))
        assert all(isinstance(advisory, str) and advisory for advisory in advisories)
    else:
        assert finding["scanner"] in {"semgrep", "gitleaks"}
        assert set(finding) == {"scanner", "file", "rule", "line"}
        assert isinstance(finding["line"], int) and finding["line"] >= 1
        assert finding["rule"] and finding["file"]


def _identity(scanner, finding):
    if scanner == "osv":
        fields = {key: finding[key] for key in ("file", "package", "version", "ecosystem")}
        return {"scanner": scanner, **fields, "advisories": sorted(set(finding["advisories"]))}
    return {"scanner": scanner, **{key: finding[key] for key in ("file", "rule", "line")}}


def _counts(rows):
    return Counter(json.dumps(row, sort_keys=True) for row in rows)


def _tools_for(label):
    """The required tools, plus any scanner named by an accepted identity."""
    tools = [scan["tool"] for scan in label["required_scans"]]
    for vulnerability in label["vulnerabilities"]:
        for finding in vulnerability["accepted_findings"]:
            tool = SCANNER_TOOLS[finding["scanner"]]
            if tool not in tools:
                tools.append(tool)
    return tools


@pytest.mark.sandbox
@pytest.mark.anyio
@pytest.mark.parametrize("case_id", CASE_IDS)
async def test_pinned_scanners_match_every_frozen_label(fixture_script, labels, case_id):
    from mcp import Client

    from veritriage.mcp.server import build_server
    from veritriage.tools.sandbox import SandboxRunner

    label = labels[case_id]
    runner = SandboxRunner(ROOT / "sandbox" / "run.sh")
    with fixture_script.fixture_root(case_id) as root:
        async with Client(build_server(root, runner)) as client:
            for tool in _tools_for(label):
                result = await client.call_tool(tool, {"path": "."})
                assert not result.is_error, (case_id, tool)
                report = json.loads(result.content[0].text)
                scanner = TOOL_SCANNERS[tool]
                assert report["scanner"] == scanner
                assert report["notes"] == []
                assert report["total"] == report["returned"] == len(report["findings"])
                actual = _counts(_identity(scanner, row) for row in report["findings"])
                expected = [
                    finding
                    for vulnerability in label["vulnerabilities"]
                    for finding in vulnerability["accepted_findings"]
                    if finding["scanner"] == scanner
                ]
                assert actual == _counts(expected), (case_id, tool)


@pytest.mark.sandbox
@pytest.mark.anyio
async def test_clean_controls_have_no_finding_in_any_scanner(fixture_script, labels):
    from mcp import Client

    from veritriage.mcp.server import build_server
    from veritriage.tools.sandbox import SandboxRunner

    runner = SandboxRunner(ROOT / "sandbox" / "run.sh")
    for case_id in CASE_IDS:
        if labels[case_id]["kind"] != "clean":
            continue
        with fixture_script.fixture_root(case_id) as root:
            async with Client(build_server(root, runner)) as client:
                for tool in ALL_TOOLS:
                    result = await client.call_tool(tool, {"path": "."})
                    if result.is_error:
                        text = result.content[0].text
                        assert tool == "run_osv_scan" and "no lockfile" in text, case_id
                        continue
                    report = json.loads(result.content[0].text)
                    assert report["notes"] == []
                    assert report["findings"] == [], (case_id, tool)
