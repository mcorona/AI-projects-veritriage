"""Generate the synthetic Week 3 case. Never import or execute its files (ADR-007)."""

import json
import string
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from veritriage.fixture_tree import verify_root, write_tree

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
LABELS = ROOT / "evals" / "cases" / "week3-memory" / "expected.json"


def _files() -> dict[str, bytes]:
    # Same synthetic pattern as the gitleaks baseline in tests/mcp/test_server_sandbox.py.
    alphabet = string.ascii_letters + string.digits
    suffix = "".join(alphabet[(7 * i + 3) % len(alphabet)] for i in range(36))
    return {
        "app.py": b"import sys\n\nvalue = eval(sys.argv[1])\n",
        "clean.py": b"import sys\n\nvalue = int(sys.argv[1])\n",
        "config.py": b'token = "ghp' + b"_" + suffix.encode("ascii") + b'"\n',
        "requirements.txt": b"pyyaml==5.3.1\n",
    }


@contextmanager
def fixture_pair() -> Iterator[Path]:
    """Use one fresh root for both runs. Only the synthetic tree is readable by the sandbox."""
    with write_tree(FIXTURES, "week3-", _files()) as root:
        verify_fixture(root)
        yield root


def verify_fixture(root: Path) -> str:
    """Recheck the generated root before each run, not just when opening the pair."""
    frozen = json.loads(LABELS.read_text(encoding="utf-8"))["fixture_sha256"]
    return verify_root(root, FIXTURES, _files(), frozen)
