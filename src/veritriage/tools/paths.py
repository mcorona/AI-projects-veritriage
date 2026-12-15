"""Confine a model-supplied path to the repository it names.

The model's output is untrusted. Every path it supplies passes through `confine` before any tool
uses it. The sandbox mounts the repository read-only, so a path that slipped past this check still
could not write, and could not reach the host.
"""

from __future__ import annotations

from pathlib import Path


def confine(root: Path, relative: str) -> str:
    """Return `relative` as a clean POSIX path under `root`, or raise ToolError."""
    raise NotImplementedError
