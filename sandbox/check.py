"""Self-check run inside the sandbox: every isolation property is tested, not assumed.

Exit code 0 only if all properties hold. Each line of output names one property and its result,
so a failing CI job says exactly which control broke.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path


def no_network() -> bool:
    """No route out: name resolution and a raw connection must both fail."""
    try:
        socket.getaddrinfo("example.com", 443)
        return False
    except OSError:
        pass
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=3):
            return False
    except OSError:
        return True


def read_only_root() -> bool:
    """Nothing outside the scratch area can be written."""
    for target in ("/opt/veritriage/probe", "/workspace/probe", "/etc/probe"):
        try:
            Path(target).write_text("x", encoding="utf-8")
            return False
        except OSError:
            continue
    return True


def scratch_is_writable() -> bool:
    """Tools still need somewhere to work: /tmp is a size-limited, non-executable tmpfs."""
    probe = Path("/tmp/probe")
    probe.write_text("x", encoding="utf-8")
    probe.unlink()
    return True


def non_root() -> bool:
    return os.getuid() != 0 and os.getgid() != 0


def no_capabilities() -> bool:
    """The effective and bounding capability sets are empty."""
    status = Path("/proc/self/status").read_text(encoding="utf-8").splitlines()
    caps = {
        line.split(":")[0]: line.split(":")[1].strip() for line in status if line.startswith("Cap")
    }
    return int(caps["CapEff"], 16) == 0 and int(caps["CapBnd"], 16) == 0


def no_new_privileges() -> bool:
    status = Path("/proc/self/status").read_text(encoding="utf-8")
    return "NoNewPrivs:\t1" in status


SCANNERS = ("semgrep", "gitleaks", "osv-scanner")


def scanners_installed() -> bool:
    """The three vendored scanners exist and answer --version."""
    for name in SCANNERS:
        try:
            result = subprocess.run(
                [name, "--version"], capture_output=True, timeout=60, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        if result.returncode != 0:
            return False
    return True


RULES_FILE = Path("/opt/veritriage/semgrep-rules.json")
OSV_CACHE = Path("/opt/veritriage/cache/osv-scalibr")


def scanner_data_present(rules_file: Path = RULES_FILE, osv_cache: Path = OSV_CACHE) -> bool:
    """The vendored offline data exists: the merged Semgrep rules and the OSV databases."""
    try:
        rules = json.loads(rules_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    has_rules = isinstance(rules, dict) and isinstance(rules.get("rules"), list)
    return has_rules and bool(rules["rules"]) and any(osv_cache.rglob("*.zip"))


CHECKS = {
    "network is unreachable": no_network,
    "root filesystem is read-only": read_only_root,
    "scratch space (/tmp) is writable": scratch_is_writable,
    "runs as a non-root user": non_root,
    "all Linux capabilities are dropped": no_capabilities,
    "privilege escalation is blocked": no_new_privileges,
    "the three scanners are installed and runnable": scanners_installed,
    "the vendored scanner data is present": scanner_data_present,
}


def main() -> int:
    failed = 0
    for name, check in CHECKS.items():
        try:
            ok = check()
        except Exception as err:  # a crashing check is a failing check
            ok = False
            name = f"{name} ({type(err).__name__})"
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
        failed += not ok
    print(f"{len(CHECKS) - failed}/{len(CHECKS)} sandbox properties hold")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
