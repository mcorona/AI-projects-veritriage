"""Shared deterministic parsing for the evaluation graders (ADR-007, ADR-008).

An answer is untrusted text: it is parsed as one strict JSON array and never executed. Each item
becomes its canonical scanner identity key, or None when it is not a valid finding.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from veritriage.agent.memory import finding_key
from veritriage.mcp.server import SCAN_TOOLS

_DIGITS = re.compile(r"[0-9]{1,10}")
_OSV_SCANNER = SCAN_TOOLS["run_osv_scan"]["scanner"]


def parse_answer(answer: str) -> tuple[str | None, ...] | None:
    """Parse an answer that must be one strict JSON array; None if it is anything else.

    Each array item becomes its canonical key, or None when the item is not a valid finding. An
    answer that is not text, or that uses NaN or Infinity, is not strict JSON.
    """
    if not isinstance(answer, str):
        return None
    try:
        parsed = json.loads(answer.strip(), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, list):
        return None
    return tuple(item_key(item) for item in parsed)


def _reject_constant(name: str) -> None:
    """Refuse the NaN and Infinity literals that Python's parser accepts beyond JSON."""
    raise ValueError(f"not a JSON value: {name}")


def item_key(item: Any) -> str | None:
    """Return the canonical key of one reported item, or None if it is not a valid finding.

    The file path and, for line-based scanners, a digit string line are canonicalized before
    hashing, so `./app.py` and `app.py` name the same finding.
    """
    if not isinstance(item, Mapping):
        return None
    scanner = item.get("scanner")
    if not isinstance(scanner, str):
        return None
    finding = _canonical_item(scanner, item)
    return None if finding is None else finding_key(scanner, finding)


def _canonical_item(scanner: str, item: Mapping[str, Any]) -> dict[str, Any] | None:
    file = _canonical_path(item.get("file"))
    if file is None:
        return None
    if scanner == _OSV_SCANNER:
        return {**item, "file": file}
    return {**item, "file": file, "line": _canonical_line(item.get("line"))}


def _canonical_path(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return PurePosixPath(value).as_posix()


def _canonical_line(value: Any) -> Any:
    """Turn a string of 1 to 10 ASCII digits into an int; anything else goes on for validation."""
    if isinstance(value, str) and _DIGITS.fullmatch(value) is not None:
        return int(value)
    return value
