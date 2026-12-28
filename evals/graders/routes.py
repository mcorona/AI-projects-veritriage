"""Follow and compare the routes of ADR-013 over stored benchmark runs.

A route gives each case to a starter model and, when its answer fails `route_check`, to a reviewer.
Both models already ran every case, so following a route makes no model call. The labels are used
only here, after the runs, to count what an accepted answer missed.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Protocol

from evals.graders.benchmark import CaseRun, grade_case
from veritriage.routing import route_check


class Result(Protocol):
    """One stored case: its run, and what it cost."""

    run: CaseRun
    cost: Decimal


@dataclass(frozen=True)
class Route:
    """What happened to every case of one route.

    `missed` counts the planted vulnerabilities that accepted answers did not earn. A case in
    `human_review` is neither detected nor missed. `cost` includes every call of both models.
    """

    starter: str
    missed: int
    human_review: tuple[str, ...]
    escalated: tuple[str, ...]
    false_alarms: int
    cost: Decimal


def accepted(run: CaseRun) -> bool:
    return route_check(run.answer, run.events, run.offered_tools).accepted


def follow(
    starter: str,
    results: Mapping[str, Result],
    reviewer: Mapping[str, Result] | None,
    labels: Mapping[str, Mapping[str, Any]],
) -> Route:
    """Send every labeled case through one route; without a reviewer, a failure goes to a person."""
    missed = false_alarms = 0
    cost = Decimal(0)
    human_review: list[str] = []
    escalated: list[str] = []
    for case_id, label in labels.items():
        result = results[case_id]
        cost += result.cost
        if not accepted(result.run) and reviewer is not None:
            escalated.append(case_id)
            result = reviewer[case_id]
            cost += result.cost
        if not accepted(result.run):
            human_review.append(case_id)
            continue
        grade = grade_case(label, result.run)
        missed += len(label["vulnerabilities"]) - grade.credited  # an invalid grade credits none
        false_alarms += grade.reported_clean
    return Route(starter, missed, tuple(human_review), tuple(escalated), false_alarms, cost)


def best(routes: Iterable[Route]) -> Route:
    """Fewest misses, then fewest cases for a person, then lowest cost, then the first name."""
    return min(
        routes, key=lambda route: (route.missed, len(route.human_review), route.cost, route.starter)
    )
