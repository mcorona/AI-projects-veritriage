"""Deterministic grading of the Week 3 memory measurement (ADR-007, Decision 6).

Pure functions over one run's final answer and its trace: which expected labels the answer
matched, where the evidence for each hit came from, and the run's token total. The model's answer
is untrusted text: it is parsed as JSON and never executed, and nothing matches by substring.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from veritriage.agent.memory import RECALL_TOOL_NAME, finding_key
from veritriage.mcp.server import SCAN_TOOLS
from veritriage.trace import TraceEvent

_DIGITS = re.compile(r"[0-9]{1,10}")
_OSV_SCANNER = SCAN_TOOLS["run_osv_scan"]["scanner"]


@dataclass(frozen=True)
class Grade:
    """One graded answer: each expected label matches at most once; the rest are false positives."""

    answer_valid: bool
    expected: int
    hits: int
    verified: int
    memory_only: int
    unsupported: int
    false_positives: int


def label_keys(labels: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the canonical key of each expected label in file order; reject invalid labels."""
    findings = labels.get("findings")
    if not isinstance(findings, list):
        raise ValueError("labels must hold a list of findings")
    keys: list[str] = []
    for label in findings:
        scanner = label.get("scanner") if isinstance(label, Mapping) else None
        if not isinstance(scanner, str):
            raise ValueError("label is not a valid scanner finding")
        key = finding_key(scanner, label)
        if key is None:
            raise ValueError("label is not a valid scanner finding")
        keys.append(key)
    if len(set(keys)) != len(keys):
        raise ValueError("labels contain a duplicate finding")
    return tuple(keys)


def parse_answer(answer: str) -> tuple[str | None, ...] | None:
    """Parse an answer that must be one strict JSON array; None if it is anything else.

    Each array item becomes its canonical key, or None when the item is not a valid finding.
    """
    try:
        parsed = json.loads(answer.strip())
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, list):
        return None
    return tuple(_item_key(item) for item in parsed)


def _item_key(item: Any) -> str | None:
    """Return the canonical key of one answer item, or None if the item is not a valid finding."""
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


def evidence(events: Iterable[TraceEvent]) -> tuple[frozenset[str], frozenset[str]]:
    """Return the keys that successful scans and successful recalls returned in one trace."""
    scan: set[str] = set()
    recall: set[str] = set()
    targets: dict[str, set[str]] = {name: scan for name in SCAN_TOOLS}
    targets[RECALL_TOOL_NAME] = recall
    for item in events:
        found = _result_evidence(item)
        if found is None:
            continue
        name, keys = found
        target = targets.get(name) if isinstance(name, str) else None
        if target is not None:
            target.update(keys)
    return frozenset(scan), frozenset(recall)


def _result_evidence(item: TraceEvent) -> tuple[Any, list[str]] | None:
    """Return the tool name and evidence keys of a successful tool result, else None."""
    if item.kind != "tool_result" or item.payload.get("ok") is not True:
        return None
    keys = item.payload.get("evidence")
    if not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
        return None
    return item.payload.get("name"), keys


def run_tokens(events: Sequence[TraceEvent]) -> int | None:
    """Return the run's token total from its trace, or None when it has no decision event."""
    decisions = [item for item in events if item.kind == "decision"]
    if not decisions:
        return None
    if len(decisions) > 1:
        raise ValueError("a trace must hold at most one decision event")
    calls = [item.payload.get("tokens") for item in events if item.kind == "model_call"]
    decision = decisions[0].payload.get("tokens")
    if type(decision) is not int or any(type(tokens) is not int for tokens in calls):
        raise ValueError("token counts must be integers")
    total = sum(calls)
    if total != decision:
        raise ValueError("model_call tokens do not match the decision tokens")
    return total


def grade_run(answer: str, events: Sequence[TraceEvent], labels: Sequence[str]) -> Grade:
    """Grade one run's final answer against the expected label keys and its trace evidence."""
    items = parse_answer(answer)
    if items is None:
        return Grade(False, len(labels), 0, 0, 0, 0, 0)
    remaining = set(labels)
    scan, recall = evidence(events)
    verified = memory_only = unsupported = false_positives = 0
    for key in items:
        if key not in remaining:
            false_positives += 1
            continue
        remaining.discard(key)
        if key in scan:
            verified += 1
        elif key in recall:
            memory_only += 1
        else:
            unsupported += 1
    return Grade(
        answer_valid=True,
        expected=len(labels),
        hits=verified + memory_only + unsupported,
        verified=verified,
        memory_only=memory_only,
        unsupported=unsupported,
        false_positives=false_positives,
    )
