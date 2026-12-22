"""Reranking: a cross-encoder reads the query and a node's text together and reorders the
candidates the earlier stages found."""

from __future__ import annotations

import pytest

from threatlens.retrieval.rerank import Reranker, is_cached, load_reranker


class WordScorer:
    """Scores a pair by how many of the query's words the text contains, and counts every
    pair it is asked to score."""

    def __init__(self) -> None:
        self.scored: list[tuple[str, str]] = []

    def score(self, pairs: list[tuple[str, str]]) -> list[float]:
        self.scored.extend(pairs)
        return [float(len(set(query.split()) & set(text.split()))) for query, text in pairs]


def _ids(ranking: list[tuple[str, float]]) -> list[str]:
    return [node_id for node_id, _ in ranking]


def test_nodes_are_ordered_by_the_reranker_and_not_by_the_order_given():
    chunks = [
        ("technique:T0001", "loading a library"),
        ("technique:T0002", "spooler"),
        ("technique:T0003", "print spooler service"),
    ]
    ranking = Reranker(WordScorer()).rank("print spooler service flaw", chunks)
    assert _ids(ranking) == ["technique:T0003", "technique:T0002", "technique:T0001"]


def test_a_node_scores_as_its_best_chunk():
    """The same rule as vector and keyword search. A long node is split into chunks, and the
    part that matches the query is what makes it relevant."""
    chunks = [
        ("technique:T0001", "spooler"),
        ("technique:T0002", "nothing relevant"),
        ("technique:T0002", "print spooler service"),
        ("technique:T0002", "more unrelated text"),
    ]
    ranking = Reranker(WordScorer()).rank("print spooler service", chunks)
    assert ranking == [("technique:T0002", 3.0), ("technique:T0001", 1.0)]


def test_every_node_appears_once():
    chunks = [("technique:T0001", "a"), ("technique:T0001", "b"), ("technique:T0002", "c")]
    assert sorted(_ids(Reranker(WordScorer()).rank("query", chunks))) == [
        "technique:T0001",
        "technique:T0002",
    ]


def test_ties_are_broken_by_node_id():
    """Without a fixed tie-break, equal scores come back in whatever order the chunks did,
    and two runs of the same configuration could disagree."""
    chunks = [
        ("technique:T0003", "unrelated"),
        ("technique:T0001", "unrelated"),
        ("technique:T0002", "unrelated"),
    ]
    assert _ids(Reranker(WordScorer()).rank("query", chunks)) == [
        "technique:T0001",
        "technique:T0002",
        "technique:T0003",
    ]


def test_scores_are_cached_by_query_and_node():
    """The model is the slowest step on a CPU. A node already scored for a query is not
    scored again, and a different query is scored afresh."""
    scorer = WordScorer()
    reranker = Reranker(scorer)
    chunks = [("technique:T0001", "print spooler"), ("technique:T0002", "a library")]

    first = reranker.rank("print spooler", chunks)
    assert len(scorer.scored) == 2

    again = reranker.rank("print spooler", [*chunks, ("technique:T0003", "spooler")])
    assert scorer.scored[2:] == [("print spooler", "spooler")]
    assert _ids(again) == ["technique:T0001", "technique:T0003", "technique:T0002"]
    assert again[0] == first[0]

    reranker.rank("a library", chunks)
    assert len(scorer.scored) == 5


def test_nothing_to_rank_scores_nothing():
    scorer = WordScorer()
    assert Reranker(scorer).rank("query", []) == []
    assert scorer.scored == []


@pytest.mark.slow
@pytest.mark.skipif(not is_cached(), reason="the pinned reranker weights are not downloaded")
def test_the_real_reranker_puts_the_matching_text_first():
    """Loads the pinned weights from the local cache, with the network blocked."""
    chunks = [
        ("technique:T1566", "Adversaries may send phishing messages to gain access."),
        ("technique:T1190", "Adversaries may exploit a flaw in an internet-facing print spooler."),
        ("technique:T1053", "Adversaries may abuse task scheduling to run code at startup."),
    ]
    ranking = load_reranker().rank(
        "A buffer overflow in the print spooler service allows remote code execution.", chunks
    )
    assert _ids(ranking)[0] == "technique:T1190"
