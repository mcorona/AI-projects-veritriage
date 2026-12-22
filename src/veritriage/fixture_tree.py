"""Safe local handling of generated synthetic fixture trees (ADR-007, ADR-008)."""

import hashlib
import os
import stat
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path


def checked_dir(path: Path, message: str) -> None:
    """Refuse a symlink, a missing directory, or a path reached through a symlink."""
    if path.is_symlink() or not path.is_dir() or path.resolve() != path:
        raise ValueError(message)


def read_member(path: Path, size: int) -> bytes:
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


def digest_tree(root: Path, files: Mapping[str, bytes]) -> str:
    """Hash the exact member names and bytes; any extra, missing, or changed member fails."""
    digest = hashlib.sha256()
    names = {path.name for path in root.iterdir()}
    if names != set(files):
        raise ValueError("unexpected fixture contents")
    for name in sorted(files):
        data = read_member(root / name, len(files[name]))
        for part in (name.encode("utf-8"), data):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
    return digest.hexdigest()


@contextmanager
def write_tree(directory: Path, prefix: str, files: Mapping[str, bytes]) -> Iterator[Path]:
    """Create one fresh root with the given members; remove it when the caller leaves."""
    checked_dir(directory, "unexpected fixture directory")
    with tempfile.TemporaryDirectory(dir=directory, prefix=prefix) as name:
        root = Path(name)
        for member, data in files.items():
            path = root / member
            with path.open("xb") as output:
                output.write(data)
            path.chmod(0o644)
        root.chmod(0o755)
        yield root


def verify_root(root: Path, directory: Path, files: Mapping[str, bytes], frozen: str) -> str:
    """Recheck a generated root against its frozen digest before every run."""
    checked_dir(root, "unexpected fixture root")
    if root.parent != directory:
        raise ValueError("unexpected fixture root")
    actual = digest_tree(root, files)
    if actual != frozen:
        raise ValueError("fixture digest mismatch")
    return actual
