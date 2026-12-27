"""The check that decides whether a model's review is accepted (ADR-013).

It compares the answer with what the scanners reported in the same run. It needs no label and calls
no model. The answer and the trace are untrusted: the check parses them and never follows them.

An accepted answer matches the scanners. It does not show that the code is safe, because the check
cannot see a vulnerability that no scanner reported.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from veritriage.evidence import finished, scan_index, shown_findings
from veritriage.grading import parse_answer
from veritriage.mcp.server import SCAN_TOOLS
from veritriage.trace import TraceEvent

REPOSITORY_ROOT = "."


@dataclass(frozen=True)
class RouteCheck:
    """Why an answer was refused, in fixed words and counts; no reason means it is accepted."""

    reasons: tuple[str, ...]

    @property
    def accepted(self) -> bool:
        return not self.reasons


def route_check(
    answer: str, events: Sequence[TraceEvent], offered_tools: Sequence[str]
) -> RouteCheck:
    """Accept a finished run whose answer holds exactly the findings that its scans showed.

    Every scanner must complete a scan of the whole repository. Nothing in a real run says which
    scanners matter, and a skipped one would hide its findings. A repository without a lockfile
    leaves osv-scanner nothing to read, so that result counts as complete. Findings from any other
    scan must be in the answer too, even when its report is partial. Repeating one is harmless.
    """
    index = scan_index(events, offered_tools)
    done = index.complete | index.without_lockfile
    reasons = [] if finished(events) else ["unfinished run"]
    reasons += [
        f"no complete scan: {tool}" for tool in SCAN_TOOLS if (tool, REPOSITORY_ROOT) not in done
    ]
    items = parse_answer(answer)
    if items is None:
        return RouteCheck((*reasons, "invalid answer"))
    shown = shown_findings(events, offered_tools)
    omitted = shown.difference(items)
    invented = [item for item in items if item not in shown]
    if omitted:
        reasons.append(f"omitted findings: {len(omitted)}")
    if invented:
        reasons.append(f"invented findings: {len(invented)}")
    return RouteCheck(tuple(reasons))
