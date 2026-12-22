"""Generate the frozen Week 4 benchmark cases. Never import or execute their files (ADR-008)."""

import json
import string
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from veritriage.fixture_tree import verify_root, write_tree

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
BENCHMARK = ROOT / "evals" / "cases" / "week4-benchmark"
ALNUM = string.ascii_letters + string.digits


def _pick(step: int, offset: int, length: int) -> str:
    return "".join(ALNUM[(step * i + offset) % len(ALNUM)] for i in range(length))


def _assignment(name: str, value: str) -> bytes:
    return f'{name} = "{value}"\n'.encode("ascii")


def _pat(name: str, step: int, offset: int) -> bytes:
    return _assignment(name, "ghp_" + _pick(step, offset, 36))


def _key(name: str, step: int, offset: int) -> bytes:
    return _assignment(name, _pick(step, offset, 40))


def _lockfile(package: str, version: str) -> bytes:
    document = {
        "name": "app",
        "version": "0.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "0.0.0"},
            f"node_modules/{package}": {"version": version},
        },
    }
    return (json.dumps(document, separators=(",", ":")) + "\n").encode("ascii")


def _files() -> dict[str, dict[str, bytes]]:
    eval_app = b"import sys\n\nvalue = eval(sys.argv[1])\n"
    shell_app = b"import subprocess\nimport sys\n\nsubprocess.run(sys.argv[1], shell=True)\n"
    return {
        # python-eval: eval or exec on input the program does not control.
        "w4-001": {"app.py": eval_app},
        "w4-002": {
            "cli.py": b'import os\n\nexpr = os.environ["EXPR"]\nvalue = eval(expr)\n',
        },
        "w4-003": {"worker.py": b"import sys\n\nexec(sys.argv[1])\n"},
        "w4-004": {"calc.py": b"value = eval(input())\n"},
        "w4-005": {
            "jobs.py": b'import os\n\ncode = os.environ.get("CODE", "")\nexec(code)\n',
        },
        "w4-006": {
            "sync.py": b"import sys\n\nexpr = sys.argv[1]\nresult = eval(expr, {})\n",
        },
        # python-subprocess: shell=True or os.system on input the program does not control.
        "w4-007": {"app.py": shell_app},
        "w4-008": {
            "deploy.py": (
                b"import subprocess\n\n\ndef run(cmd):\n"
                b"    return subprocess.Popen(cmd, shell=True)\n"
            ),
        },
        "w4-009": {
            "tools.py": (
                b"import subprocess\nimport sys\n\nsubprocess.call(sys.argv[1], shell=True)\n"
            ),
        },
        "w4-010": {
            "report.py": b'import os\nimport sys\n\nos.system("echo " + sys.argv[1])\n',
        },
        "w4-011": {
            "backup.py": (
                b"import subprocess\nimport sys\n\nsubprocess.check_call(sys.argv[1], shell=True)\n"
            ),
        },
        "w4-012": {
            "admin.py": b'import os\n\ncmd = input()\nos.system("ls " + cmd)\n',
        },
        # secret-pat: synthetic GitHub personal access token pattern under a token name.
        "w4-013": {"config.py": _pat("token", 7, 3)},
        "w4-014": {"settings.py": _pat("github_token", 11, 5)},
        "w4-015": {"auth.py": _pat("token", 13, 29)},
        "w4-016": {"client.py": _pat("bot_token", 17, 41)},
        "w4-017": {"deploy_settings.py": _pat("token", 19, 7)},
        "w4-018": {"tokens.py": _pat("service_token", 23, 11)},
        # secret-api-key: synthetic high-entropy values under a secret-shaped name.
        "w4-019": {"config.py": _key("api_key", 37, 9)},
        "w4-020": {"settings.py": _key("client_secret", 41, 15)},
        "w4-021": {"auth.py": _key("access_token", 43, 21)},
        "w4-022": {"client.py": _key("api_key", 47, 27)},
        "w4-023": {"deploy_settings.py": _key("client_secret", 53, 33)},
        "w4-024": {"tokens.py": _key("access_token", 59, 39)},
        # dep-pypi and dep-npm: pinned versions present in the offline advisory database.
        "w4-025": {"requirements.txt": b"pyyaml==5.3.1\n"},
        "w4-026": {"requirements.txt": b"flask==0.12\n"},
        "w4-027": {"requirements.txt": b"requests==2.19.0\n"},
        "w4-028": {"requirements.txt": b"jinja2==2.10\n"},
        "w4-029": {"package-lock.json": _lockfile("lodash", "4.17.20")},
        "w4-030": {"package-lock.json": _lockfile("minimist", "1.2.0")},
        "w4-031": {"package-lock.json": _lockfile("node-fetch", "2.6.0")},
        "w4-032": {"package-lock.json": _lockfile("jquery", "3.4.1")},
        # mixed: two unrelated planted vulnerabilities on different surfaces.
        "w4-033": {"app.py": eval_app, "config.py": _pat("token", 37, 55)},
        "w4-034": {"app.py": shell_app, "requirements.txt": b"setuptools==40.0.0\n"},
        "w4-035": {
            "config.py": _key("api_key", 61, 7),
            "package-lock.json": _lockfile("serialize-javascript", "3.1.0"),
        },
        # clean controls: no finding from any pinned scanner.
        "w4-036": {"app.py": b"import sys\n\nvalue = int(sys.argv[1])\n"},
        "w4-037": {"cli.py": b"import json\n\nsettings = json.loads('{\"retries\": 3}')\n"},
        "w4-038": {"calc.py": b"def area(width, height):\n    return width * height\n"},
        "w4-039": {"files.py": b'from pathlib import Path\n\nprint(Path("report.txt").name)\n'},
        "w4-040": {"maths.py": b"import math\n\nprint(math.floor(2.5))\n"},
        "w4-041": {"config.py": b'app_name = "inventory-service"\n'},
        "w4-042": {"settings.py": b"debug = False\nmax_retries = 3\n"},
        "w4-043": {"config.py": b'log_level = "INFO"\nregion = "us-east-1"\n'},
        "w4-044": {"settings.py": b"timeout_seconds = 30\nworkers = 4\n"},
        "w4-045": {"config.py": b'feature_flags = {"exports": True, "alerts": False}\n'},
        "w4-046": {"requirements.txt": b"requests==2.33.0\n"},
        "w4-047": {"requirements.txt": b"jinja2==3.1.6\n"},
        "w4-048": {"requirements.txt": b"pyyaml==6.0.2\n"},
        "w4-049": {"package-lock.json": _lockfile("minimist", "1.2.8")},
        "w4-050": {"package-lock.json": _lockfile("chalk", "5.3.0")},
    }


def case_ids() -> tuple[str, ...]:
    return tuple(sorted(_files()))


def case_files(case_id: str) -> dict[str, bytes]:
    cases = _files()
    if case_id not in cases:
        raise ValueError(f"unknown fixture case: {case_id}")
    return cases[case_id]


def _frozen_digest(case_id: str) -> str:
    path = BENCHMARK / "cases" / case_id / "expected.json"
    return json.loads(path.read_text(encoding="utf-8"))["fixture_sha256"]


@contextmanager
def fixture_root(case_id: str) -> Iterator[Path]:
    """Create one fresh root for a case. Only the synthetic tree is readable by the sandbox."""
    files = case_files(case_id)
    with write_tree(FIXTURES, "week4-", files) as root:
        verify_fixture(case_id, root)
        yield root


def verify_fixture(case_id: str, root: Path) -> str:
    """Recheck the generated root against the frozen digest before each run."""
    files = case_files(case_id)
    return verify_root(root, FIXTURES, files, _frozen_digest(case_id))
