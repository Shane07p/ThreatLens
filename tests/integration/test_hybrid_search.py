"""Row B: vector and keyword search fused, over the same stored chunks."""

from __future__ import annotations

import math
import os

import pytest
from sqlalchemy import text

from threatlens.graph.store import get_engine, init_schema, upsert_node_chunks, upsert_nodes
from threatlens.models import Node
from threatlens.retrieval.bm25 import load_bm25_index
from threatlens.retrieval.embed import EMBEDDING_DIM
from threatlens.retrieval.pipeline import (
    Resources,
    RetrievalConfig,
    RetrievalQuery,
    RetrievalResult,
    retrieve,
)

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(not os.getenv("THREATLENS_TEST_DSN"), reason="no THREATLENS_TEST_DSN"),
    pytest.mark.usefixtures("configured_env"),
]

STRONG = RetrievalConfig(name="A'", filter_to_target=True)
HYBRID = RetrievalConfig(name="B", filter_to_target=True, lexical=True)


def _at(similarity: float) -> list[float]:
    """A vector with this cosine similarity to the query vector."""
    return [similarity, math.sqrt(1 - similarity**2), *([0.0] * (EMBEDDING_DIM - 2))]


class QueryEncoder:
    def encode(self, texts: list[str]) -> list[list[float]]:
        return [_at(1.0) for _ in texts]


@pytest.fixture(scope="module")
def engine():
    eng = get_engine(os.environ["THREATLENS_TEST_DSN"])
    init_schema(eng)
    return eng


# The word match is only third by meaning. The nearest node shares no word with the query.
CHUNKS = {
    "cve:CVE-2021-34527": ("spooler flaw", 1.0),
    "mitigation:M0001": ("stop the spooler", 0.95),
    "technique:T0001": ("loading a library", 0.9),
    "technique:T0002": ("running a script", 0.8),
    "technique:T0003": ("abusing the spooler", 0.7),
    **{f"technique:T1{i:03d}": (f"filler{i}", 0.5 - i / 100) for i in range(10)},
}


@pytest.fixture
def conn(engine):
    with engine.begin() as c:
        c.execute(text("TRUNCATE nodes CASCADE"))
        upsert_nodes(
            c,
            [
                Node(
                    id=node_id,
                    kind=node_id.split(":")[0],
                    external_id=node_id.split(":")[1],
                    name=node_id,
                    source_url="https://example.test",
                )
                for node_id in CHUNKS
            ],
        )
        upsert_node_chunks(
            c,
            [
                {"node_id": node_id, "chunk_ix": 0, "text": words, "embedding": str(_at(sim))}
                for node_id, (words, sim) in CHUNKS.items()
            ],
        )
        yield c


def _search(
    conn, config: RetrievalConfig, limit: int = 50, exclude: str = "cve:CVE-2021-34527"
) -> RetrievalResult:
    query = RetrievalQuery(
        text="print spooler flaw",
        target_kind="technique",
        limit=limit,
        exclude_ids=frozenset({exclude}),
    )
    resources = Resources(encoder=QueryEncoder(), lexical=load_bm25_index(conn))
    return retrieve(conn, query, config, resources)


def _ids(result: RetrievalResult) -> list[str]:
    return [r.node_id for r in result.ranking]


def test_a_word_match_moves_a_node_above_nearer_ones(conn):
    assert _ids(_search(conn, STRONG))[:3] == [
        "technique:T0001",
        "technique:T0002",
        "technique:T0003",
    ]
    assert _ids(_search(conn, HYBRID))[:3] == [
        "technique:T0003",
        "technique:T0001",
        "technique:T0002",
    ]


def test_keyword_search_obeys_the_same_limits_on_what_may_be_returned(conn):
    """The excluded CVE and the mitigation both contain the word."""
    assert set(_ids(_search(conn, HYBRID))) == set(_ids(_search(conn, STRONG)))


def test_an_excluded_node_does_not_come_back_through_keyword_search(conn):
    """It is the best word match and the right kind, so only the exclusion keeps it out."""
    assert "technique:T0003" not in _ids(_search(conn, HYBRID, exclude="technique:T0003"))


def test_a_short_ranking_is_the_start_of_a_long_one(conn):
    """Both searches are fused whole. Cutting each one first would let `limit` change the
    order, so hit@5 would depend on how long a ranking was asked for."""
    longest = _ids(_search(conn, HYBRID))
    for limit in (1, 2, 3, 5):
        assert _ids(_search(conn, HYBRID, limit=limit)) == longest[:limit]


def test_the_stages_show_what_each_search_found(conn):
    result = _search(conn, HYBRID, limit=5)
    assert [(s.name, s.candidates) for s in result.stages] == [
        ("encode", None),
        ("dense", 13),
        ("lexical", 1),
        ("fuse", 13),
    ]
    assert len(result.ranking) == 5


@pytest.mark.negative
def test_a_hybrid_config_without_its_index_is_refused(conn):
    """Falling back to vector search would publish row A' under the name of row B."""
    query = RetrievalQuery(text="spooler", target_kind="technique", limit=5)
    with pytest.raises(ValueError, match="BM25 index"):
        retrieve(conn, query, HYBRID, Resources(encoder=QueryEncoder()))
