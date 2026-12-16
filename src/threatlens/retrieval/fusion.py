"""Combine rankings whose scores are on different scales."""

from __future__ import annotations

from collections.abc import Sequence


def reciprocal_rank_fusion(rankings: Sequence[Sequence[str]], k: int) -> list[tuple[str, float]]:
    """Fuse rankings by position: an item scores the sum of 1 / (k + rank) over the rankings
    it appears in, with ranks starting at 1.

    Ranks and not scores, because a cosine similarity and a BM25 score have nothing in common
    and rescaling them to look comparable hides mistakes. A larger `k` makes agreement between
    rankings count for more, next to a first place in one of them.

    Each ranking lists an item once, best first. Returns (item, score), best first, with ties
    in item order.
    """
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, item in enumerate(ranking, start=1):
            scores[item] = scores.get(item, 0.0) + 1 / (k + rank)
    return sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))
