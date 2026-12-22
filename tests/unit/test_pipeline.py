"""The parts of the retrieval interface that need no database."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from threatlens.retrieval import pipeline
from threatlens.retrieval.embed import StubEncoder
from threatlens.retrieval.pipeline import (
    RankedNode,
    Resources,
    RetrievalConfig,
    RetrievalQuery,
    RetrievalResult,
    Stage,
    retrieve,
)
from threatlens.retrieval.rerank import Reranker


def _result(seconds: float, score: float = 0.9) -> RetrievalResult:
    return RetrievalResult(
        ranking=(RankedNode("technique:T1190", score),),
        anchors=None,
        stages=(Stage("dense", candidates=1, seconds=seconds),),
    )


def test_results_that_differ_only_in_timing_are_equal():
    """Two runs never take exactly as long. Comparing the timings would make every check
    that a configuration is deterministic fail at random."""
    assert _result(seconds=0.1) == _result(seconds=0.9)
    assert _result(seconds=0.1, score=0.9) != _result(seconds=0.1, score=0.8)


@pytest.mark.negative
@pytest.mark.parametrize("blank", ["", "  \n"])
def test_a_query_with_no_text_is_refused(blank: str):
    """A CVE can have no description. Encoding nothing still gives a vector, so the search
    would return a normal-looking ranking that means nothing."""
    conn = Mock()
    query = RetrievalQuery(text=blank, target_kind="technique", limit=5)
    with pytest.raises(ValueError, match="no text"):
        retrieve(conn, query, RetrievalConfig(name="A"), Resources(encoder=StubEncoder()))
    conn.execute.assert_not_called()


@pytest.mark.negative
def test_reranking_without_a_loaded_reranker_is_refused():
    conn = Mock()
    query = RetrievalQuery(text="print spooler flaw", target_kind="technique", limit=5)
    with pytest.raises(ValueError, match="reranker"):
        retrieve(
            conn, query, RetrievalConfig(name="D", rerank=True), Resources(encoder=StubEncoder())
        )
    conn.execute.assert_not_called()


@pytest.mark.negative
def test_a_reranked_ranking_longer_than_what_was_reranked_is_refused(monkeypatch):
    """Past the reranked candidates there is no reranker score. Appending the rest in their
    old order would put two scales in one ranking; cutting them off would shorten it."""
    monkeypatch.setattr(pipeline, "get_settings", lambda: SimpleNamespace(rerank_candidates=10))
    conn = Mock()
    query = RetrievalQuery(text="print spooler flaw", target_kind="technique", limit=11)
    resources = Resources(encoder=StubEncoder(), reranker=Reranker(Mock()))
    with pytest.raises(ValueError, match="10"):
        retrieve(conn, query, RetrievalConfig(name="D", rerank=True), resources)
    conn.execute.assert_not_called()
