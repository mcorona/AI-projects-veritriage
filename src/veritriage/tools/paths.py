"""Confine a model-supplied path to the repository it names.

The model's output is untrusted. Every path it supplies passes through `confine` before any tool
uses it. The sandbox mounts the repository read-only, so a path that slipped past this check still
could not write, and could not reach the host.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from veritriage.tools import ToolError

MAX_PATH_CHARS = 255


def confine(root: Path, relative: str) -> str:
    """Return `relative` as a clean POSIX path under `root`, or raise ToolError."""
    if not 0 < len(relative) <= MAX_PATH_CHARS:
        raise ToolError(f"path must be 1 to {MAX_PATH_CHARS} characters")
    if "\x00" in relative or "\\" in relative:
        raise ToolError("path must not contain NUL bytes or backslashes")
    posix = PurePosixPath(relative)
    if posix.is_absolute() or ".." in posix.parts:
        raise ToolError("path must be relative and must not contain '..'")
    if not posix.parts:
        raise ToolError("path must name a file or a directory")
    base = root.resolve()
    if not (base / posix).resolve().is_relative_to(base):
        raise ToolError("path leaves the repository (is it a symbolic link?)")
    return posix.as_posix()
