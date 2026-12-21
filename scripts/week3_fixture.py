"""Generate the synthetic Week 3 case. Never import or execute its files (ADR-007)."""

import hashlib
import json
import os
import stat
import string
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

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


def _checked_dir(path: Path, message: str) -> None:
    if path.is_symlink() or not path.is_dir() or path.resolve() != path:
        raise ValueError(message)


@contextmanager
def fixture_pair() -> Iterator[Path]:
    """Use one fresh root for both runs. Only the synthetic tree is readable by the sandbox."""
    _checked_dir(FIXTURES, "unexpected fixture directory")
    with tempfile.TemporaryDirectory(dir=FIXTURES, prefix="week3-") as directory:
        root = Path(directory)
        for name, data in _files().items():
            path = root / name
            with path.open("xb") as output:
                output.write(data)
            path.chmod(0o644)
        root.chmod(0o755)
        verify_fixture(root)
        yield root


def _read_member(path: Path, size: int) -> bytes:
    """Reject links and special files. Bound reads even if a member grows after the check."""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("unexpected fixture member")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if info.st_nlink != 1 or info.st_size != size:
            raise ValueError("unexpected fixture link or size")
        data = source.read(size + 1)
        if len(data) != size:
            raise ValueError("unexpected fixture member size")
        return data


def verify_fixture(root: Path) -> str:
    """Recheck the generated root before each run, not just when opening the pair."""
    _checked_dir(root, "unexpected fixture root")
    if root.parent != FIXTURES:
        raise ValueError("unexpected fixture root")
    files = _files()
    if {p.name for p in root.iterdir()} != files.keys():
        raise ValueError("unexpected fixture contents")
    digest = hashlib.sha256()
    for name in sorted(files):
        data = _read_member(root / name, len(files[name]))
        for part in (name.encode("utf-8"), data):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
    actual = digest.hexdigest()
    if actual != json.loads(LABELS.read_text(encoding="utf-8"))["fixture_sha256"]:
        raise ValueError("fixture digest mismatch")
    return actual
