"""The npm scan must fit in the sandbox's memory limit without help from swap (ADR-006).

`sandbox/run.sh` limits memory but not swap, so a scan that needs more memory passes on a host with
free swap and dies on another one. This test turns swap off to get the same answer everywhere. It
needs the sandbox image, so it carries the `sandbox` marker.
"""

import json
import os
import subprocess

import pytest

IMAGE = os.environ.get("VERITRIAGE_SANDBOX_IMAGE", "veritriage-sandbox:local")
LOCKFILE = {
    "name": "fixture",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "fixture", "version": "1.0.0"},
        "node_modules/lodash": {"version": "4.17.15"},
    },
}


@pytest.mark.sandbox
def test_the_npm_scan_fits_in_the_memory_limit_without_swap(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps(LOCKFILE), encoding="utf-8")
    tmp_path.chmod(0o755)  # the sandbox runs as another user

    scan = subprocess.run(
        [
            *("docker", "run", "--rm", "--network", "none", "--read-only", "--cpus", "1"),
            *("--tmpfs", "/tmp:size=64m", "--memory", "512m", "--memory-swap", "512m"),
            *("--mount", f"type=bind,source={tmp_path},target=/workspace,readonly", IMAGE),
            *("osv-scanner", "scan", "source", "--offline", "--verbosity", "error"),
            *("--format", "json", "-r", "/workspace"),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )

    assert scan.returncode == 1, scan.stderr[-500:]  # 1 means vulnerabilities; 137 means killed
    [result] = json.loads(scan.stdout)["results"]
    assert result["packages"][0]["package"]["name"] == "lodash"
