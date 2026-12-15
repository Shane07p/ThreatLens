"""The parts of the retrieval interface that need no database."""

from __future__ import annotations

from unittest.mock import Mock

import pytest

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
