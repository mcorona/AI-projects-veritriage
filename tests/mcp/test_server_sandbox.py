"""End to end: the scanned repository cannot blind the scanners (ADR-006, Decision 5).

Each test builds a synthetic repository in a temporary directory, plants at most one input that the
repository controls, and calls the real server. Every scan goes through `sandbox/run.sh` into the
sandbox image, with the server's own argument lists. The fixtures are only ever scanned, never
executed.

For each scanner, a baseline with nothing planted proves that the fixture produces its finding at
all. Each planted case then asserts that the same finding survives one planted input from
ADR-006's table.

These tests need the sandbox image, so they carry the `sandbox` marker. `make test` deselects it;
`make test-sandbox` and the `sandbox` CI job, which builds the image first, run them. A missing
image fails the tests; it never skips them.
"""

from __future__ import annotations

import json
import os
import string
import subprocess
from pathlib import Path

import pytest
from mcp import Client

from veritriage.mcp.server import build_server
from veritriage.tools.sandbox import SandboxRunner

pytestmark = [pytest.mark.anyio, pytest.mark.sandbox]

REPO = Path(__file__).resolve().parents[2]
IMAGE = os.environ.get("VERITRIAGE_SANDBOX_IMAGE", "veritriage-sandbox:local")

TOKEN_RULE = "github-pat"
EVAL_RULE = "python.lang.security.audit.eval-detected"
EVAL_SOURCE = "import sys\n\nvalue = eval(sys.argv[1])\n"
VULNERABLE_PIN = "pyyaml==5.3.1\n"
# The advisory group that osv-scanner 2.7.1 reports for that pin from the image's offline database.
PYYAML_ADVISORIES = ("PYSEC-2021-142", "GHSA-8q59-q68h-6hv4")
# semgrep 1.189.0 skips larger files unless --max-target-bytes says otherwise (see its --help).
SEMGREP_DEFAULT_MAX_TARGET_BYTES = 1_000_000


@pytest.fixture(scope="module")
def runner() -> SandboxRunner:
    """The real sandbox runner. A missing image fails every test here; it never skips one."""
    found = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
    assert found.returncode == 0, f"no sandbox image {IMAGE!r}; build it with `make sandbox-build`"
    return SandboxRunner(REPO / "sandbox" / "run.sh")


def write(root: Path, relative: str, text: str) -> None:
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def plant(root: Path, files: dict[str, str]) -> None:
    """Write each file of a fixture, keyed by its path relative to the repository root."""
    for relative, text in files.items():
        write(root, relative, text)


def fake_github_token() -> str:
    """A made-up token that gitleaks' github-pat rule matches, assembled when the test runs.

    No secret-shaped string sits in this file, so the gitleaks gate needs no allowlist for it.
    """
    alphabet = string.ascii_letters + string.digits
    return "ghp" + "_" + "".join(alphabet[(7 * i + 3) % len(alphabet)] for i in range(36))


def plant_token(root: Path, relative: str = "config.py", comment: str = "") -> None:
    write(root, relative, f'token = "{fake_github_token()}"{comment}\n')


def open_to_sandbox(root: Path) -> None:
    """Let the sandbox's unprivileged UID read the fixture on Linux.

    pytest creates tmp_path as owner-only (0700), owned by the CI runner's user. Docker on a
    Linux runner keeps that ownership, while the image runs as 10001:10001 and cannot enter
    /workspace. These fixtures hold only synthetic data, so they can be world-readable.
    """
    root.chmod(0o755)
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)


async def scan(root: Path, runner: SandboxRunner, tool: str, path: str = ".") -> dict:
    """One scan through the real server. An error answer fails the test and shows its text."""
    open_to_sandbox(root)
    async with Client(build_server(root, runner)) as client:
        result = await client.call_tool(tool, {"path": path})
    text = "".join(block.text for block in result.content)
    assert not result.is_error, f"the scan answered with an error: {text}"
    return json.loads(text)


def has_finding(answer: dict, rule: str, file: str) -> bool:
    return any(f["rule"] == rule and f["file"] == file for f in answer["findings"])


def has_pyyaml(answer: dict, file: str) -> bool:
    return any(
        f["file"] == file and set(PYYAML_ADVISORIES) & set(f["advisories"])
        for f in answer["findings"]
    )


# --- gitleaks -----------------------------------------------------------------------------------


async def test_gitleaks_baseline_reports_the_planted_token(tmp_path, runner):
    plant_token(tmp_path)

    answer = await scan(tmp_path, runner, "run_gitleaks")

    assert has_finding(answer, TOKEN_RULE, "config.py"), answer["findings"]


async def test_gitleaks_ignores_the_repositorys_gitleaks_toml(tmp_path, runner):
    plant_token(tmp_path)
    write(tmp_path, ".gitleaks.toml", 'title = "planted: a config with no rules"\n')

    answer = await scan(tmp_path, runner, "run_gitleaks")

    assert has_finding(answer, TOKEN_RULE, "config.py"), answer["findings"]


async def test_gitleaks_ignores_a_root_gitleaksignore_when_a_subdirectory_is_scanned(
    tmp_path, runner
):
    plant_token(tmp_path, "pkg/config.py")
    write(tmp_path, ".gitleaksignore", f"/workspace/pkg/config.py:{TOKEN_RULE}:1\n")

    answer = await scan(tmp_path, runner, "run_gitleaks", "pkg")

    assert has_finding(answer, TOKEN_RULE, "pkg/config.py"), answer["findings"]


async def test_gitleaks_ignores_gitleaks_allow_comments(tmp_path, runner):
    plant_token(tmp_path, comment="  # gitleaks:allow")

    answer = await scan(tmp_path, runner, "run_gitleaks")

    assert has_finding(answer, TOKEN_RULE, "config.py"), answer["findings"]


async def test_gitleaks_discloses_a_gitleaksignore_in_the_scanned_directory(tmp_path, runner):
    # No flag stops gitleaks from honoring this file, so the finding may stay hidden; the answer
    # must say so instead (ADR-006, Decision 2).
    plant_token(tmp_path)
    write(tmp_path, ".gitleaksignore", f"/workspace/config.py:{TOKEN_RULE}:1\n")

    answer = await scan(tmp_path, runner, "run_gitleaks")

    notes = answer.get("notes", [])
    assert any(".gitleaksignore" in note and "incomplete" in note for note in notes), notes


# --- semgrep ------------------------------------------------------------------------------------


# The first case plants nothing and proves that the fixture produces its finding at all; each other
# case plants one input from ADR-006's table: the files to write, and where the finding must be.
SEMGREP_CASES = {
    "nothing planted": ({"app.py": EVAL_SOURCE}, "app.py"),
    "a nosemgrep comment": (
        {"app.py": EVAL_SOURCE.replace("])\n", "])  # nosemgrep\n")},
        "app.py",
    ),
    "a root .semgrepignore": (
        {"ignored/app.py": EVAL_SOURCE, ".semgrepignore": "ignored/\n"},
        "ignored/app.py",
    ),
    "a nested .semgrepignore": (
        {"sub/app.py": EVAL_SOURCE, "sub/.semgrepignore": "app.py\n"},
        "sub/app.py",
    ),
}


@pytest.mark.parametrize(
    ("files", "finding_file"), list(SEMGREP_CASES.values()), ids=list(SEMGREP_CASES)
)
async def test_semgrep_reports_the_planted_eval(tmp_path, runner, files, finding_file):
    plant(tmp_path, files)

    answer = await scan(tmp_path, runner, "run_semgrep")

    assert has_finding(answer, EVAL_RULE, finding_file), answer["findings"]


async def test_semgrep_scans_a_file_past_its_default_size_limit(tmp_path, runner):
    filler = "# filler that pushes this file past semgrep's default size limit\n"
    repeats = SEMGREP_DEFAULT_MAX_TARGET_BYTES // len(filler) + 1
    write(tmp_path, "app.py", EVAL_SOURCE + filler * repeats)
    assert (tmp_path / "app.py").stat().st_size > SEMGREP_DEFAULT_MAX_TARGET_BYTES

    answer = await scan(tmp_path, runner, "run_semgrep")

    assert has_finding(answer, EVAL_RULE, "app.py"), answer["findings"]


# --- osv-scanner --------------------------------------------------------------------------------


IGNORED_VULNS_TOML = "".join(
    f'[[IgnoredVulns]]\nid = "{advisory}"\n\n' for advisory in PYYAML_ADVISORIES
)
PACKAGE_OVERRIDES_TOML = (
    '[[PackageOverrides]]\nname = "pyyaml"\necosystem = "PyPI"\nignore = true\n'
)

# Every case writes the vulnerable pin to requirements.txt. The first case plants nothing else and
# proves that the fixture produces its finding at all; each other case plants one input from
# ADR-006's table.
OSV_CASES = {
    "nothing planted": {},
    "IgnoredVulns in osv-scanner.toml": {"osv-scanner.toml": IGNORED_VULNS_TOML},
    "PackageOverrides in osv-scanner.toml": {"osv-scanner.toml": PACKAGE_OVERRIDES_TOML},
    "a .gitignore": {".gitignore": "requirements.txt\n"},
}


@pytest.mark.parametrize("planted", list(OSV_CASES.values()), ids=list(OSV_CASES))
async def test_osv_reports_the_vulnerable_pin(tmp_path, runner, planted):
    plant(tmp_path, {"requirements.txt": VULNERABLE_PIN, **planted})

    answer = await scan(tmp_path, runner, "run_osv_scan")

    assert has_pyyaml(answer, "requirements.txt"), answer["findings"]
