"""ADR-010: how the scores of the judge are compared with the ratings of the author."""

import importlib.util
import sys
from fractions import Fraction

import pytest


@pytest.fixture(scope="module")
def agreement(pytestconfig):
    path = pytestconfig.rootpath / "evals" / "graders" / "agreement.py"
    spec = importlib.util.spec_from_file_location("agreement", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


def pairs(**counts):
    """`j2a1=3` is three items that the judge scored 2 and the author rated 1."""
    return [(int(name[1]), int(name[3])) for name, count in counts.items() for _ in range(count)]


def test_the_table_has_the_judge_in_rows_and_the_author_in_columns(agreement):
    result = agreement.compare(pairs(j2a1=3, j0a0=1))

    assert result.table == ((1, 0, 0), (0, 0, 0), (0, 3, 0))
    assert result.items == 4


def test_the_criterion_is_met_at_its_exact_limits(agreement):
    # 16 of 20 agree, and 3 of the 4 items that the author rated low get a low score.
    result = agreement.compare(pairs(j2a2=13, j0a0=2, j1a1=1, j2a1=1, j1a2=3))

    assert (result.exact, result.low_captured) == (Fraction(16, 20), Fraction(3, 4))
    assert result.outcome == "met"


@pytest.mark.parametrize(
    "counts",
    [
        {"j2a2": 12, "j0a0": 2, "j1a1": 1, "j2a1": 1, "j1a2": 4},  # agreement is 15 of 20
        {"j2a2": 30, "j0a0": 2, "j2a1": 2},  # only half of the low items are caught
    ],
)
def test_missing_either_part_of_the_criterion_is_not_enough(agreement, counts):
    assert agreement.compare(pairs(**counts)).outcome == "not met"


def test_a_low_score_captures_a_low_item_even_when_the_number_differs(agreement):
    assert agreement.compare(pairs(j1a0=2, j0a1=2)).low_captured == 1


def test_fewer_than_four_low_ratings_are_inconclusive_even_with_full_agreement(agreement):
    result = agreement.compare(pairs(j2a2=97, j0a0=3))

    assert (result.exact, result.outcome) == (1, "inconclusive")


@pytest.mark.parametrize(("sample", "outcome"), [(20, "met"), (21, "inconclusive")])
def test_a_tenth_of_the_sample_may_be_lost_and_no_more(agreement, sample, outcome):
    pairs_left = pairs(j0a0=9, j2a2=9)

    assert agreement.compare(pairs_left, sample=sample).outcome == outcome


def test_no_items_give_no_rates(agreement):
    result = agreement.compare([])

    assert (result.items, result.exact, result.low_captured, result.kappa) == (0, None, None, None)
    assert result.outcome == "inconclusive"


def test_kappa_is_one_for_full_agreement_and_zero_for_chance(agreement):
    assert agreement.compare(pairs(j0a0=5, j1a1=5, j2a2=5)).kappa == 1
    assert agreement.compare(pairs(j0a0=1, j0a2=1, j2a0=1, j2a2=1)).kappa == 0


def test_kappa_weighs_a_miss_by_its_squared_distance(agreement):
    # Rows (2, 0, 2) and columns (1, 0, 3): chance gives 2 misses of distance 2, and there is 1.
    result = agreement.compare(pairs(j0a0=1, j0a2=1, j2a2=2))

    assert result.kappa == Fraction(1, 2)


def test_kappa_is_undefined_when_every_score_is_the_same(agreement):
    result = agreement.compare(pairs(j2a2=10))

    assert (result.exact, result.kappa) == (1, None)


@pytest.mark.parametrize("pair", [(3, 0), (0, -1), (True, 0), (1.0, 1)])
def test_a_score_outside_the_scale_is_an_error(agreement, pair):
    with pytest.raises(ValueError, match="score"):
        agreement.compare([pair])
