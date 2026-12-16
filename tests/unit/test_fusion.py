"""Reciprocal rank fusion: combining rankings whose scores cannot be compared."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from threatlens.retrieval.fusion import reciprocal_rank_fusion


@pytest.mark.parametrize(
    ("rankings", "fused"),
    [
        # Agreement beats one first place: 1/62 + 1/62 > 1/61.
        ([["a", "b"], ["c", "b"]], ["b", "a", "c"]),
        # First in one list and missing from the other still places well.
        ([["a", "b", "c"], ["b", "c"]], ["b", "c", "a"]),
        ([["a", "b", "c"], ["d"]], ["a", "d", "b", "c"]),
        # Equal sums are ordered by id, not by which list came first.
        ([["b", "a"], ["a", "b"]], ["a", "b"]),
        ([["a", "b"], []], ["a", "b"]),
        ([[], []], []),
    ],
)
def test_known_ranks_give_the_known_order(rankings, fused):
    assert [item for item, _ in reciprocal_rank_fusion(rankings, k=60)] == fused


def test_ranks_start_at_one():
    assert reciprocal_rank_fusion([["a", "b"]], k=60) == [("a", 1 / 61), ("b", 1 / 62)]


def test_a_smaller_k_favours_the_top_of_each_list():
    """k decides how much a first place is worth next to two middling ones."""
    rankings = [["a", "x", "y", "b"], ["c", "z", "w", "b"]]
    assert reciprocal_rank_fusion(rankings, k=60)[0][0] == "b"
    assert reciprocal_rank_fusion(rankings, k=0)[0][0] == "a"


ranking = st.lists(st.sampled_from("abcdefgh"), unique=True)


@given(first=ranking, second=ranking)
def test_the_order_of_the_rankings_does_not_matter(first, second):
    fused = reciprocal_rank_fusion([first, second], k=60)
    assert fused == reciprocal_rank_fusion([second, first], k=60)
    assert {item for item, _ in fused} == set(first) | set(second)


@given(ranking)
def test_fusing_one_ranking_keeps_its_order(only):
    assert [item for item, _ in reciprocal_rank_fusion([only], k=60)] == only
