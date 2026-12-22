"""Deterministic grading and profile selection for the Week 4 benchmark (ADR-008, D1-D3).

Pure functions over frozen labels, the frozen manifest, and the recorded runs of one profile.
The model's answer and trace are untrusted data: an answer must be one strict JSON array, and a
scan counts only when the trace links an offered tool call to a successful, complete envelope.
Nothing here calls a model or reads files. Anything that cannot support a score fails closed as
INVALID with a reason, never as a clean or reduced score.

Case reason codes (``CaseGrade.reasons``):
- ``UNFINISHED_RUN``: the trace does not hold exactly one decision event with outcome "finished".
- ``INVALID_ANSWER``: the answer is not one strict JSON array.
- ``INVALID_LABEL``: the case label is malformed, ambiguous, or names another case.
- ``NOT_OFFERED``: a required scan tool was not offered to the client for this case.
- ``MISSING_SCAN``: no tool call links to a result for the required tool and path.
- ``FAILED_SCAN``: the linked result reports failure (its ``ok`` is not True).
- ``INCOMPLETE_SCAN``: the linked result is not a complete, consistent scan report.

Profile reason codes (``ProfileGrade.reasons``) repeat a case reason as ``"<code>: <case_id>"``
and add ``INVALID_MANIFEST``, ``INVALID_LABEL`` (``"invalid label map: <case_id>"``),
``MISSING_CASE``, ``DUPLICATE_CASE``, ``UNEXPECTED_CASE``, and ``ZERO_DENOMINATOR``.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from veritriage.agent.memory import finding_key
from veritriage.grading import item_key, parse_answer
from veritriage.mcp.server import SCAN_TOOLS
from veritriage.trace import TraceEvent

PASS = "PASS"
FAIL = "FAIL"
INVALID = "INVALID"

UNFINISHED_RUN = "unfinished run"
INVALID_ANSWER = "invalid answer"
INVALID_LABEL = "invalid label map"
NOT_OFFERED = "required tool not offered"
MISSING_SCAN = "missing required scan"
FAILED_SCAN = "failed required scan"
INCOMPLETE_SCAN = "incomplete required scan"

INVALID_MANIFEST = "invalid manifest"
MISSING_CASE = "missing case"
DUPLICATE_CASE = "duplicate case"
UNEXPECTED_CASE = "unexpected case"
ZERO_DENOMINATOR = "zero denominator"

_ENVELOPE_KEYS = frozenset({"scanner", "path", "total", "returned", "findings", "notes"})
_OSV_SCANNER = SCAN_TOOLS["run_osv_scan"]["scanner"]
_LINE_FIELDS = frozenset({"scanner", "file", "rule", "line"})
_OSV_FIELDS = frozenset({"scanner", "file", "package", "version", "ecosystem", "advisories"})
_CASE_REASON_ORDER = (
    UNFINISHED_RUN,
    INVALID_ANSWER,
    INVALID_LABEL,
    NOT_OFFERED,
    MISSING_SCAN,
    FAILED_SCAN,
    INCOMPLETE_SCAN,
)


@dataclass(frozen=True)
class CaseRun:
    """One execution of one benchmark case.

    ``answer`` is the final model text, ``events`` is that run's trace, and ``offered_tools``
    names the tools the client was offered for this case.
    """

    case_id: str
    answer: str
    events: Sequence[TraceEvent]
    offered_tools: Sequence[str]


@dataclass(frozen=True)
class CaseGrade:
    """Deterministic result of one case run.

    ``planted`` counts the case's planted vulnerabilities (0 for a clean control), ``credited``
    counts those credited by the answer and scan evidence, and ``missed`` lists the uncredited
    vulnerability IDs in label order. ``repeated`` counts exact repetitions of a reported identity
    after its first occurrence; ``extra`` counts invalid answer items and first reported identities
    on a positive case that is not an accepted identity; ``reported_clean`` is True when a clean
    control's answer array holds at least one item. When ``valid`` is False, every counter is zero,
    ``missed`` is empty, and ``reported_clean`` is False.
    """

    case_id: str
    valid: bool
    reasons: tuple[str, ...]
    planted: int
    credited: int
    missed: tuple[str, ...]
    extra: int
    repeated: int
    reported_clean: bool


@dataclass(frozen=True)
class ProfileGrade:
    """Outcome of one profile over its complete benchmark run.

    ``recall`` and ``false_alarm_rate`` are exact Fractions over the full denominators, or None
    when the outcome is INVALID; an INVALID grade also has every counter equal to zero and a
    nonempty ``reasons`` tuple.
    """

    profile_id: str
    outcome: str
    recall: Fraction | None
    false_alarm_rate: Fraction | None
    credited: int
    planted: int
    clean_reported: int
    clean_total: int
    extra: int
    repeated: int
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Selection:
    """Best eligible profile under the false alarm limit, and whether it meets the recall target."""

    winner: str | None
    objective_met: bool


@dataclass(frozen=True)
class _ParsedLabel:
    case_id: str
    kind: str
    required: tuple[tuple[str, str], ...]
    vulnerabilities: tuple[tuple[str, frozenset[str]], ...]


@dataclass(frozen=True)
class _Manifest:
    cases: tuple[str, ...]
    recall_min: Fraction
    false_alarm_max: Fraction


@dataclass
class _ScanIndex:
    tools: frozenset[str]
    evidence: set[str]
    complete: set[tuple[str, str]]
    failed: set[tuple[str, str]]
    incomplete: set[tuple[str, str]]
    ambiguous: bool


# --- Label validation ---------------------------------------------------------------------


def _canonical_fields(identity: Mapping[str, Any]) -> bool:
    """Check a valid identity for its exact fields and nonempty, sorted, distinct advisories."""
    if identity["scanner"] != _OSV_SCANNER:
        return set(identity) == _LINE_FIELDS
    if set(identity) != _OSV_FIELDS:
        return False
    advisories = identity["advisories"]
    if not advisories:
        return False
    return advisories == sorted(set(advisories))


def _accepted_key(identity: Any) -> str | None:
    """Return the canonical key of an accepted identity, or None if it is not canonical."""
    if not isinstance(identity, Mapping):
        return None
    scanner = identity.get("scanner")
    if not isinstance(scanner, str):
        return None
    key = finding_key(scanner, identity)
    if key is None:
        return None
    if item_key(identity) != key:
        return None
    return key if _canonical_fields(identity) else None


def _vulnerability_fields(item: Any) -> tuple[str, list[Any]] | None:
    if not isinstance(item, Mapping):
        return None
    if set(item) != {"vulnerability_id", "accepted_findings"}:
        return None
    vulnerability_id = item.get("vulnerability_id")
    accepted = item.get("accepted_findings")
    if not isinstance(vulnerability_id, str):
        return None
    if not vulnerability_id:
        return None
    if not isinstance(accepted, list):
        return None
    if not accepted:
        return None
    return vulnerability_id, accepted


def _vulnerability(item: Any) -> tuple[str, frozenset[str]] | None:
    fields = _vulnerability_fields(item)
    if fields is None:
        return None
    vulnerability_id, accepted = fields
    keys: set[str] = set()
    for identity in accepted:
        key = _accepted_key(identity)
        if key is None:
            return None
        if key in keys:
            return None
        keys.add(key)
    return vulnerability_id, frozenset(keys)


def _claim_identities(owners: dict[str, str], vulnerability_id: str, keys: frozenset[str]) -> bool:
    for key in keys:
        if owners.setdefault(key, vulnerability_id) != vulnerability_id:
            return False
    return True


def _parse_vulnerabilities(value: list[Any]) -> tuple[tuple[str, frozenset[str]], ...] | None:
    parsed: list[tuple[str, frozenset[str]]] = []
    ids: set[str] = set()
    owners: dict[str, str] = {}
    for item in value:
        vulnerability = _vulnerability(item)
        if vulnerability is None:
            return None
        vulnerability_id, keys = vulnerability
        if vulnerability_id in ids:
            return None
        ids.add(vulnerability_id)
        if not _claim_identities(owners, vulnerability_id, keys):
            return None
        parsed.append(vulnerability)
    return tuple(parsed)


def _vulnerabilities(value: Any, kind: str) -> tuple[tuple[str, frozenset[str]], ...] | None:
    if not isinstance(value, list):
        return None
    if kind == "clean" and value:
        return None
    if kind == "positive" and not value:
        return None
    return _parse_vulnerabilities(value)


def _required_scan(item: Any) -> tuple[str, str] | None:
    if not isinstance(item, Mapping):
        return None
    if set(item) != {"tool", "path"}:
        return None
    tool = item.get("tool")
    path = item.get("path")
    if not isinstance(tool, str):
        return None
    if tool not in SCAN_TOOLS:
        return None
    if not isinstance(path, str):
        return None
    if not path:
        return None
    return tool, path


def _required_scans(value: Any) -> tuple[tuple[str, str], ...] | None:
    if not isinstance(value, list):
        return None
    if not value:
        return None
    pairs: list[tuple[str, str]] = []
    for item in value:
        pair = _required_scan(item)
        if pair is None:
            return None
        pairs.append(pair)
    if len(set(pairs)) != len(pairs):
        return None
    return tuple(pairs)


def _parse_label(label: Any, case_id: str) -> _ParsedLabel | None:
    if not isinstance(label, Mapping):
        return None
    if label.get("case_id") != case_id:
        return None
    kind = label.get("kind")
    if kind not in ("positive", "clean"):
        return None
    required = _required_scans(label.get("required_scans"))
    if required is None:
        return None
    vulnerabilities = _vulnerabilities(label.get("vulnerabilities"), kind)
    if vulnerabilities is None:
        return None
    return _ParsedLabel(case_id, kind, required, vulnerabilities)


# --- Trace validation and evidence ---------------------------------------------------------


def _finished(events: Sequence[TraceEvent]) -> bool:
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


def _record_scan(index: _ScanIndex, call: Mapping[str, Any], result: Mapping[str, Any]) -> None:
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
    index: _ScanIndex,
) -> None:
    for call_id, call_items in calls.items():
        linked = results.get(call_id)
        if linked:
            _record_scan(index, call_items[0].payload, linked[0].payload)


def _scan_index(events: Sequence[TraceEvent], offered: Sequence[str]) -> _ScanIndex:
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
    index = _ScanIndex(tools, set(), set(), set(), set(), ambiguous)
    if not ambiguous:
        _link_unique(calls, results, index)
    return index


def _required_scan_reason(pair: tuple[str, str], index: _ScanIndex) -> set[str]:
    if pair in index.complete:
        return set()
    if pair in index.incomplete:
        return {INCOMPLETE_SCAN}
    if pair in index.failed:
        return {FAILED_SCAN}
    return {MISSING_SCAN}


def _scan_reasons(parsed: _ParsedLabel, offered: Sequence[str], index: _ScanIndex) -> set[str]:
    if any(tool not in offered for tool, _ in parsed.required):
        return {NOT_OFFERED}
    if index.ambiguous:
        return {INCOMPLETE_SCAN}
    reasons: set[str] = set()
    for pair in parsed.required:
        reasons.update(_required_scan_reason(pair, index))
    return reasons


# --- Case grading --------------------------------------------------------------------------


def _case_reasons(
    parsed: _ParsedLabel,
    run: CaseRun,
    items: tuple[str | None, ...] | None,
    index: _ScanIndex,
) -> tuple[str, ...]:
    reasons: set[str] = set()
    if not _finished(run.events):
        reasons.add(UNFINISHED_RUN)
    if items is None:
        reasons.add(INVALID_ANSWER)
    reasons.update(_scan_reasons(parsed, run.offered_tools, index))
    return tuple(code for code in _CASE_REASON_ORDER if code in reasons)


def _invalid_case(case_id: str, reasons: tuple[str, ...]) -> CaseGrade:
    return CaseGrade(
        case_id=case_id,
        valid=False,
        reasons=reasons,
        planted=0,
        credited=0,
        missed=(),
        extra=0,
        repeated=0,
        reported_clean=False,
    )


def _tally(items: Sequence[str | None]) -> tuple[set[str], int, int]:
    """Return first-seen keys, exact repetitions after the first, and invalid items."""
    seen: set[str] = set()
    repeated = 0
    invalid = 0
    for key in items:
        if key is None:
            invalid += 1
        elif key in seen:
            repeated += 1
        else:
            seen.add(key)
    return seen, repeated, invalid


def _valid_grade(
    parsed: _ParsedLabel,
    items: tuple[str | None, ...],
    evidence: set[str],
    case_id: str,
) -> CaseGrade:
    reported, repeated, invalid = _tally(items)
    if parsed.kind == "clean":
        return CaseGrade(
            case_id=case_id,
            valid=True,
            reasons=(),
            planted=0,
            credited=0,
            missed=(),
            extra=0,
            repeated=repeated,
            reported_clean=bool(items),
        )
    accepted = {key for _, keys in parsed.vulnerabilities for key in keys}
    credited = 0
    missed: list[str] = []
    for vulnerability_id, keys in parsed.vulnerabilities:
        if keys & reported & evidence:
            credited += 1
        else:
            missed.append(vulnerability_id)
    return CaseGrade(
        case_id=case_id,
        valid=True,
        reasons=(),
        planted=len(parsed.vulnerabilities),
        credited=credited,
        missed=tuple(missed),
        extra=invalid + len(reported - accepted),
        repeated=repeated,
        reported_clean=False,
    )


def grade_case(label: Mapping[str, Any], run: CaseRun) -> CaseGrade:
    """Grade one case run against its frozen label.

    The label carries ``case_id``, ``kind`` ("positive" or "clean"), ``required_scans``, and
    ``vulnerabilities``; other fields are metadata and ignored. ``required_scans`` is a nonempty
    list of distinct ``{"tool", "path"}`` mappings where ``tool`` is an ADR-004 scan tool and
    ``path`` is a nonempty string. A clean control has an empty ``vulnerabilities`` list; a
    positive case has a nonempty list of ``{"vulnerability_id", "accepted_findings"}`` with
    distinct nonempty IDs and nonempty lists of canonical ADR-007 identities: only the identity
    fields, with OSV advisories nonempty, sorted, and distinct. No identity may appear twice in a
    case, in one vulnerability or in two. A label that breaks any of these rules, or whose
    ``case_id`` differs from the run, returns INVALID_LABEL.

    Validity (ADR-008, D2): the trace holds exactly one decision event, whose outcome is
    "finished"; the answer is one strict JSON array; every required tool is in
    ``run.offered_tools``; and each required scan is satisfied by a tool call for that tool whose
    JSON object arguments name the required path, linked by call ID (unique among tool calls and
    among results) to a result with the same name, ``ok`` True, and an output JSON envelope whose
    scanner matches the tool, path matches the call, notes are empty, ``total`` and ``returned``
    are integers equal to each other and to the findings count, every finding is valid, and the
    recorded evidence list equals the findings' canonical keys in report order. Malformed, deeply
    nested, or non-UTF-8 input in the answer, arguments, or output makes the affected item, call,
    or scan invalid; it never raises. Reasons are distinct codes from the case vocabulary.

    Credit (ADR-008, D1): evidence is the union of the keys of the findings in every complete
    linked scan by an offered tool, required or not, whichever path it scanned. A scan by a tool
    that was not offered gives no evidence. A vulnerability is credited once when the answer
    reports one of its accepted identity keys and that same key is in the evidence. Accepted
    identities, verified or not, are never extra findings, and an exact repetition of a reported
    identity earns no extra credit: it counts in ``repeated``.
    """
    parsed = _parse_label(label, run.case_id)
    if parsed is None:
        return _invalid_case(run.case_id, (INVALID_LABEL,))
    items = parse_answer(run.answer)
    index = _scan_index(run.events, run.offered_tools)
    reasons = _case_reasons(parsed, run, items, index)
    if reasons:
        return _invalid_case(run.case_id, reasons)
    return _valid_grade(parsed, items, index.evidence, run.case_id)


# --- Profile grading -----------------------------------------------------------------------


def _target(value: Any) -> Fraction | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return Fraction(value) if 0 <= value <= 1 else None
    if not isinstance(value, float):
        return None
    if not math.isfinite(value):
        return None
    if value < 0 or value > 1:
        return None
    return Fraction(str(value))


def _case_ids(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, list):
        return None
    if not all(isinstance(case_id, str) and case_id for case_id in value):
        return None
    if len(set(value)) != len(value):
        return None
    return tuple(value)


def _manifest(manifest: Mapping[str, Any]) -> _Manifest | None:
    if not isinstance(manifest, Mapping):
        return None
    cases = _case_ids(manifest.get("cases"))
    if cases is None:
        return None
    targets = manifest.get("targets")
    if not isinstance(targets, Mapping):
        return None
    recall_min = _target(targets.get("recall_min"))
    false_alarm_max = _target(targets.get("false_alarm_max"))
    if recall_min is None or false_alarm_max is None:
        return None
    return _Manifest(cases, recall_min, false_alarm_max)


def _required_manifest(manifest: Mapping[str, Any]) -> _Manifest:
    parsed = _manifest(manifest)
    if parsed is None:
        raise ValueError("manifest is invalid")
    return parsed


def _parse_labels(
    manifest: _Manifest, labels: Mapping[str, Mapping[str, Any]]
) -> tuple[dict[str, _ParsedLabel], tuple[str, ...]]:
    if not isinstance(labels, Mapping):
        return {}, (INVALID_LABEL,)
    parsed: dict[str, _ParsedLabel] = {}
    reasons: list[str] = []
    for case_id in manifest.cases:
        label = labels.get(case_id)
        result = _parse_label(label, case_id) if label is not None else None
        if result is None:
            reasons.append(f"{INVALID_LABEL}: {case_id}")
        else:
            parsed[case_id] = result
    known = set(manifest.cases)
    for case_id in labels:
        if case_id not in known:
            reasons.append(f"{INVALID_LABEL}: {case_id}")
    return parsed, tuple(reasons)


def _structural_reasons(
    manifest: _Manifest, runs_by_case: Mapping[str, list[CaseRun]]
) -> list[str]:
    reasons: list[str] = []
    for case_id in manifest.cases:
        count = len(runs_by_case.get(case_id, ()))
        if count == 0:
            reasons.append(f"{MISSING_CASE}: {case_id}")
        elif count > 1:
            reasons.append(f"{DUPLICATE_CASE}: {case_id}")
    known = set(manifest.cases)
    for case_id in runs_by_case:
        if case_id not in known:
            reasons.append(f"{UNEXPECTED_CASE}: {case_id}")
    return reasons


def _case_grades(
    manifest: _Manifest,
    labels: Mapping[str, Mapping[str, Any]],
    runs_by_case: Mapping[str, list[CaseRun]],
) -> tuple[dict[str, CaseGrade], list[str]]:
    grades: dict[str, CaseGrade] = {}
    reasons: list[str] = []
    for case_id in manifest.cases:
        case_runs = runs_by_case.get(case_id, [])
        if len(case_runs) != 1:
            continue
        grade = grade_case(labels[case_id], case_runs[0])
        grades[case_id] = grade
        if not grade.valid:
            reasons.extend(f"{code}: {case_id}" for code in grade.reasons)
    return grades, reasons


def _invalid_profile(profile_id: str, reasons: tuple[str, ...]) -> ProfileGrade:
    return ProfileGrade(
        profile_id=profile_id,
        outcome=INVALID,
        recall=None,
        false_alarm_rate=None,
        credited=0,
        planted=0,
        clean_reported=0,
        clean_total=0,
        extra=0,
        repeated=0,
        reasons=reasons,
    )


def _clean_reported(labels: Mapping[str, _ParsedLabel], grades: Mapping[str, CaseGrade]) -> int:
    count = 0
    for case_id, label in labels.items():
        if label.kind == "clean" and grades[case_id].reported_clean:
            count += 1
    return count


def _valid_profile(
    profile_id: str,
    manifest: _Manifest,
    labels: Mapping[str, _ParsedLabel],
    grades: Mapping[str, CaseGrade],
    planted: int,
    clean_total: int,
) -> ProfileGrade:
    credited = sum(grade.credited for grade in grades.values())
    clean_reported = _clean_reported(labels, grades)
    recall = Fraction(credited, planted)
    false_alarm_rate = Fraction(clean_reported, clean_total)
    recall_met = recall >= manifest.recall_min
    false_alarm_met = false_alarm_rate <= manifest.false_alarm_max
    return ProfileGrade(
        profile_id=profile_id,
        outcome=PASS if recall_met and false_alarm_met else FAIL,
        recall=recall,
        false_alarm_rate=false_alarm_rate,
        credited=credited,
        planted=planted,
        clean_reported=clean_reported,
        clean_total=clean_total,
        extra=sum(grade.extra for grade in grades.values()),
        repeated=sum(grade.repeated for grade in grades.values()),
        reasons=(),
    )


def grade_profile(
    profile_id: str,
    manifest: Mapping[str, Any],
    labels: Mapping[str, Mapping[str, Any]],
    runs: Sequence[CaseRun],
) -> ProfileGrade:
    """Grade one profile over its complete benchmark run and apply the manifest targets.

    The manifest holds ``cases``, a list of distinct nonempty case IDs, and ``targets``, a mapping
    with finite numbers ``recall_min`` and ``false_alarm_max`` in [0, 1]. Anything else returns
    INVALID_MANIFEST. ``labels`` must map exactly the manifest cases, each label must pass
    ``grade_case`` validation and carry its own case ID; any label problem returns
    ``"invalid label map: <case_id>"``, or INVALID_LABEL alone when ``labels`` is not a mapping.

    A manifest case without a run is MISSING_CASE, a case run more than once is DUPLICATE_CASE,
    and a run whose case ID is not in the manifest is UNEXPECTED_CASE. Any invalid case run
    invalidates the whole profile: its reasons are repeated as ``"<code>: <case_id>"``. Structural
    run problems come first (missing and duplicate in manifest order, then unexpected in run
    order), then case failures in manifest order, then ``"zero denominator: recall"`` when there
    are no planted pairs and ``"zero denominator: false alarm"`` when there are no clean controls.

    For a valid profile, recall is credited pairs over planted pairs, the false alarm rate is
    clean controls whose answer reported any item over all clean controls, and the counters are
    sums over cases. The two rates are unrounded Fractions compared with exact arithmetic. The
    outcome is PASS when recall >= recall_min and false_alarm_rate <= false_alarm_max, else FAIL.
    """
    parsed_manifest = _manifest(manifest)
    if parsed_manifest is None:
        return _invalid_profile(profile_id, (INVALID_MANIFEST,))
    parsed_labels, label_reasons = _parse_labels(parsed_manifest, labels)
    if label_reasons:
        return _invalid_profile(profile_id, label_reasons)
    runs_by_case: dict[str, list[CaseRun]] = {}
    for item in runs:
        runs_by_case.setdefault(item.case_id, []).append(item)
    grades, case_reasons = _case_grades(parsed_manifest, labels, runs_by_case)
    reasons = [*_structural_reasons(parsed_manifest, runs_by_case), *case_reasons]
    planted = sum(len(label.vulnerabilities) for label in parsed_labels.values())
    clean_total = sum(1 for label in parsed_labels.values() if label.kind == "clean")
    if planted == 0:
        reasons.append(f"{ZERO_DENOMINATOR}: recall")
    if clean_total == 0:
        reasons.append(f"{ZERO_DENOMINATOR}: false alarm")
    if reasons:
        return _invalid_profile(profile_id, tuple(reasons))
    return _valid_profile(profile_id, parsed_manifest, parsed_labels, grades, planted, clean_total)


def _eligible(grade: ProfileGrade, false_alarm_max: Fraction) -> bool:
    return grade.outcome != INVALID and grade.false_alarm_rate <= false_alarm_max


def _rank(grade: ProfileGrade) -> tuple[Fraction, Fraction, str]:
    return (-grade.recall, grade.false_alarm_rate, grade.profile_id)


def select_profile(grades: Sequence[ProfileGrade], manifest: Mapping[str, Any]) -> Selection:
    """Choose the best eligible profile under the false alarm limit (ADR-008, D3).

    Profiles with outcome INVALID or a false alarm rate above ``targets.false_alarm_max`` are not
    eligible. Among the rest choose the highest recall, then the lowest false alarm rate, then the
    lexicographically smallest profile ID; nothing else breaks a tie. ``objective_met`` is True
    only when a winner exists and its recall is at least ``targets.recall_min``. With no eligible
    profile the winner is None and the objective is not met. Duplicate profile IDs or a malformed
    manifest raise ``ValueError``.
    """
    parsed = _required_manifest(manifest)
    seen: set[str] = set()
    for grade in grades:
        if grade.profile_id in seen:
            raise ValueError(f"duplicate profile id: {grade.profile_id}")
        seen.add(grade.profile_id)
    eligible = [grade for grade in grades if _eligible(grade, parsed.false_alarm_max)]
    if not eligible:
        return Selection(None, False)
    winner = min(eligible, key=_rank)
    return Selection(winner.profile_id, winner.recall >= parsed.recall_min)
