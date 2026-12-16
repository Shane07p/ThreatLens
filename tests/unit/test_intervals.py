"""Confidence intervals. The holdout is about 164 CVEs, so a score without one invites
reading a difference that is only noise."""

from __future__ import annotations

import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from threatlens.eval.metrics import bootstrap_interval, wilson_interval


def hits(successes: int, total: int) -> list[float]:
    return [1.0] * successes + [0.0] * (total - successes)


# Published values for the 95% Wilson score interval, without continuity correction.
@pytest.mark.parametrize(
    ("successes", "total", "low", "high"),
    [
        (50, 100, 0.4038, 0.5962),
        (8, 10, 0.4902, 0.9433),
        (0, 10, 0.0, 0.2775),
        (10, 10, 0.7225, 1.0),
    ],
)
def test_wilson_matches_published_values(successes, total, low, high):
    assert wilson_interval(hits(successes, total)) == pytest.approx((low, high), abs=5e-5)


def test_wilson_does_not_claim_certainty_when_every_query_missed():
    """The textbook interval is zero wide here: ten misses would prove it never works."""
    interval = wilson_interval(hits(0, 10))
    assert interval is not None
    assert interval[0] == 0.0 and interval[1] > 0.2


@pytest.mark.negative
def test_wilson_refuses_scores_that_are_not_hits_or_misses():
    """Recall per query is a fraction. Treating its mean as a success rate gives an interval
    that looks right and means nothing."""
    with pytest.raises(ValueError, match="bootstrap_interval"):
        wilson_interval([1.0, 1 / 3, 0.0])


@pytest.mark.parametrize("interval", [wilson_interval, bootstrap_interval])
def test_no_queries_give_no_interval(interval):
    assert interval([]) is None


@pytest.mark.parametrize("interval", [wilson_interval, bootstrap_interval])
def test_more_queries_give_a_narrower_interval(interval):
    few, many = interval(hits(6, 20)), interval(hits(60, 200))
    assert few is not None and many is not None
    assert many[1] - many[0] < few[1] - few[0]


def test_bootstrap_agrees_with_wilson_where_both_apply():
    """Two unrelated methods on the same hits. This is what would show a wrong percentile or
    an interval for something other than the mean."""
    scores = hits(90, 300)
    assert bootstrap_interval(scores) == pytest.approx(wilson_interval(scores), abs=0.01)


def test_bootstrap_gives_the_same_interval_every_time_and_in_any_order():
    """A run that was interrupted and resumed can finish its queries in another order. The
    published interval must not depend on that."""
    scores = [1.0, 0.5, 1 / 3, 0.0, 0.25, 1.0, 0.0, 0.2] * 10
    shuffled = random.Random(1).sample(scores, len(scores))
    assert bootstrap_interval(scores) == bootstrap_interval(scores) == bootstrap_interval(shuffled)


def test_bootstrap_of_identical_scores_has_no_width():
    assert bootstrap_interval([0.5] * 20) == (0.5, 0.5)


@given(st.lists(st.booleans(), min_size=1, max_size=200))
def test_wilson_contains_the_score_and_stays_between_zero_and_one(outcomes):
    scores = [float(o) for o in outcomes]
    interval = wilson_interval(scores)
    assert interval is not None
    assert 0.0 <= interval[0] <= sum(scores) / len(scores) <= interval[1] <= 1.0
