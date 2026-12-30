"""Agreement between the judge and the author, and the acceptance criterion of ADR-010.

Pure functions over pairs of scores, `(judge, author)`, one pair for each rationale. The formulas
are in `evals/judge/calibration.md`. The rates are exact fractions, so a limit is met or not met
without rounding.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from fractions import Fraction

SCALE = (0, 1, 2)
EXACT_MIN = Fraction(80, 100)
LOW_CAPTURE_MIN = Fraction(75, 100)
LOW_ITEMS_MIN = 4
COVERAGE_MIN = Fraction(90, 100)  # of the sampled items; the rest are failed calls of the judge

MET = "met"
NOT_MET = "not met"
INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Agreement:
    """`table` has a row for each judge score and a column for each rating of the author.

    `low_captured` is the share of the items rated 0 or 1 that the judge scored below 2. A rate is
    None when it has no items, and `kappa` is None when it is undefined.
    """

    table: tuple[tuple[int, ...], ...]
    items: int
    exact: Fraction | None
    low_items: int
    low_captured: Fraction | None
    kappa: Fraction | None
    outcome: str


def compare(pairs: Iterable[tuple[int, int]], *, sample: int | None = None) -> Agreement:
    """Compare the scores and apply the acceptance criterion.

    `sample` is how many items the author rated. When too many of them have no judge score, the
    result is inconclusive, because the ones that are left may be the easy ones.
    """
    counts = [[0] * len(SCALE) for _ in SCALE]
    for judge, author in pairs:
        if any(type(score) is not int or score not in SCALE for score in (judge, author)):
            raise ValueError("a score must be 0, 1, or 2")
        counts[judge][author] += 1
    items = sum(map(sum, counts))
    low_items = sum(row[0] + row[1] for row in counts)
    exact = _share(sum(counts[score][score] for score in SCALE), items)
    low_captured = _share(low_items - counts[2][0] - counts[2][1], low_items)
    is_covered = sample is None or items >= COVERAGE_MIN * sample
    return Agreement(
        table=tuple(map(tuple, counts)),
        items=items,
        exact=exact,
        low_items=low_items,
        low_captured=low_captured,
        kappa=_kappa(counts, items),
        outcome=_outcome(exact, low_items, low_captured) if is_covered else INCONCLUSIVE,
    )


def _share(part: int, whole: int) -> Fraction | None:
    return Fraction(part, whole) if whole else None


def _outcome(exact: Fraction | None, low_items: int, low_captured: Fraction | None) -> str:
    if low_items < LOW_ITEMS_MIN or exact is None or low_captured is None:
        return INCONCLUSIVE
    return MET if exact >= EXACT_MIN and low_captured >= LOW_CAPTURE_MIN else NOT_MET


def _kappa(counts: list[list[int]], items: int) -> Fraction | None:
    """Quadratic weighted kappa. The common factor of the weights cancels out."""
    rows = [sum(row) for row in counts]
    columns = [sum(row[score] for row in counts) for score in SCALE]
    cells = [(judge, author, (judge - author) ** 2) for judge in SCALE for author in SCALE]
    observed = sum(weight * counts[judge][author] for judge, author, weight in cells)
    expected = sum(weight * rows[judge] * columns[author] for judge, author, weight in cells)
    return 1 - Fraction(observed * items, expected) if expected else None
