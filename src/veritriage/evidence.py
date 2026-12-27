"""What the scanners reported in one run, read from its trace (ADR-008, D2).

The benchmark grader and the routing check share this module, so both accept the same evidence. A
trace holds untrusted text from tools and from the model. A scan counts only when a call to an
offered tool links to a successful, complete, and consistent report. Malformed input makes the
affected scan incomplete; it never raises.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from veritriage.agent.memory import finding_key
from veritriage.mcp.server import OSV_HINTS, SCAN_TOOLS
from veritriage.trace import TraceEvent

_NO_LOCKFILE = f"error: {OSV_HINTS[128]}"
_ENVELOPE_KEYS = frozenset({"scanner", "path", "total", "returned", "findings", "notes"})


@dataclass
class ScanIndex:
    """The linked scans of one run, as (tool, path) pairs, and the keys of their findings.

    ``without_lockfile`` holds the failed scans in which osv-scanner found no lockfile to read.
    ``ambiguous`` is True when a call ID repeats among calls or among results. The index is then
    empty, because no result can be linked to one call.
    """

    tools: frozenset[str]
    evidence: set[str]
    complete: set[tuple[str, str]]
    failed: set[tuple[str, str]]
    without_lockfile: set[tuple[str, str]]
    incomplete: set[tuple[str, str]]
    ambiguous: bool


def finished(events: Sequence[TraceEvent]) -> bool:
    """Whether the trace holds exactly one decision, and its outcome is "finished"."""
    decisions = [item for item in events if item.kind == "decision"]
    if len(decisions) != 1:
        return False
    payload = decisions[0].payload
    return isinstance(payload, Mapping) and payload.get("outcome") == "finished"


def _call_path(payload: Mapping[str, Any]) -> str | None:
    arguments = payload.get("arguments")
    if not isinstance(arguments, str):
        return None
    try:
        parsed = json.loads(arguments)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, Mapping):
        return None
    path = parsed.get("path")
    return path if isinstance(path, str) else None


def _decode_report(output: str) -> Mapping[str, Any] | None:
    try:
        report = json.loads(output)
    except (ValueError, RecursionError):
        return None
    return report if isinstance(report, Mapping) else None


def _valid_header(report: Mapping[str, Any], scanner: str, path: str) -> bool:
    if set(report) != _ENVELOPE_KEYS:
        return False
    if report["scanner"] != scanner:
        return False
    if report["path"] != path:
        return False
    return report["notes"] == []


def _envelope_keys(scanner: str, findings: list[Any]) -> tuple[str, ...] | None:
    keys: list[str] = []
    for finding in findings:
        key = finding_key(scanner, finding)
        if key is None:
            return None
        keys.append(key)
    return tuple(keys)


def _report_keys(scanner: str, report: Mapping[str, Any]) -> tuple[str, ...] | None:
    total = report["total"]
    returned = report["returned"]
    findings = report["findings"]
    if type(total) is not int or type(returned) is not int:
        return None
    if not isinstance(findings, list):
        return None
    if total != returned or returned != len(findings):
        return None
    return _envelope_keys(scanner, findings)


def _complete_scan(tool: str, path: str, result: Mapping[str, Any]) -> tuple[str, ...] | None:
    output = result.get("output")
    if not isinstance(output, str):
        return None
    report = _decode_report(output)
    if report is None:
        return None
    scanner = SCAN_TOOLS[tool]["scanner"]
    if not _valid_header(report, scanner, path):
        return None
    keys = _report_keys(scanner, report)
    if keys is None:
        return None
    if result.get("evidence") != list(keys):
        return None
    return keys


def _record_scan(index: ScanIndex, call: Mapping[str, Any], result: Mapping[str, Any]) -> None:
    tool = call.get("name")
    path = _call_path(call)
    if not isinstance(tool, str):
        return
    if tool not in index.tools:
        return
    if path is None:
        return
    pair = (tool, path)
    if result.get("name") != tool:
        index.incomplete.add(pair)
        return
    if result.get("ok") is not True:
        index.failed.add(pair)
        if tool == "run_osv_scan" and result.get("output") == _NO_LOCKFILE:
            index.without_lockfile.add(pair)
        return
    keys = _complete_scan(tool, path, result)
    if keys is None:
        index.incomplete.add(pair)
        return
    index.complete.add(pair)
    index.evidence.update(keys)


def _has_duplicates(groups: Mapping[str, list[TraceEvent]]) -> bool:
    return any(len(items) > 1 for items in groups.values())


def _link_unique(
    calls: Mapping[str, list[TraceEvent]],
    results: Mapping[str, list[TraceEvent]],
    index: ScanIndex,
) -> None:
    for call_id, call_items in calls.items():
        linked = results.get(call_id)
        if linked:
            _record_scan(index, call_items[0].payload, linked[0].payload)


def scan_index(events: Sequence[TraceEvent], offered: Sequence[str]) -> ScanIndex:
    """Index the linked scans of the offered scan tools; any other tool gives no evidence."""
    calls: dict[str, list[TraceEvent]] = {}
    results: dict[str, list[TraceEvent]] = {}
    for item in events:
        payload = item.payload
        if not isinstance(payload, Mapping):
            continue
        call_id = payload.get("id")
        if not isinstance(call_id, str):
            continue
        if item.kind == "tool_call":
            calls.setdefault(call_id, []).append(item)
        elif item.kind == "tool_result":
            results.setdefault(call_id, []).append(item)
    ambiguous = _has_duplicates(calls) or _has_duplicates(results)
    tools = frozenset(SCAN_TOOLS).intersection(offered)
    index = ScanIndex(tools, set(), set(), set(), set(), set(), ambiguous)
    if not ambiguous:
        _link_unique(calls, results, index)
    return index


def shown_findings(events: Sequence[TraceEvent], offered: Sequence[str]) -> set[str]:
    """The keys of every finding that a successful scan showed, even in an incomplete report.

    The loop records these keys from the full output, before the trace cuts it. They are not
    evidence that a scan was complete; they only show which findings an answer must not hide.
    """
    tools = frozenset(SCAN_TOOLS).intersection(offered)
    shown: set[str] = set()
    for item in events:
        if item.kind == "tool_result" and item.payload.get("name") in tools:
            shown.update(item.payload.get("evidence") or ())
    return shown
