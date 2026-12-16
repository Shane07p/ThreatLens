"""Vector search over real pgvector: the naive baseline, and the stronger one that searches
only the kind of node being asked for.

Vectors are written by hand. The stub encoder's vectors are all positive, so any two of
them look alike and no test built on it could tell a right ranking from a wrong one.
"""

from __future__ import annotations

import math
import os

import pytest
from sqlalchemy import text

from threatlens.graph.store import get_engine, init_schema, upsert_node_chunks, upsert_nodes
from threatlens.models import Node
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
]

NAIVE = RetrievalConfig(name="A")
FILTERED = RetrievalConfig(name="A'", filter_to_target=True)


def _at(similarity: float, length: float = 1.0) -> list[float]:
    """A vector whose cosine similarity to the query vector is exactly `similarity`."""
    other = math.sqrt(1.0 - similarity**2)
    return [length * similarity, length * other, *([0.0] * (EMBEDDING_DIM - 2))]


class RecordingEncoder:
    """Always returns the query vector, and remembers what it was asked to encode."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def encode(self, texts: list[str]) -> list[list[float]]:
        self.calls.append(texts)
        return [_at(1.0) for _ in texts]


@pytest.fixture(scope="module")
def engine():
    eng = get_engine(os.environ["THREATLENS_TEST_DSN"])
    init_schema(eng)
    return eng


@pytest.fixture
def conn(engine):
    with engine.begin() as c:
        c.execute(text("TRUNCATE nodes CASCADE"))
        yield c


def _plant(conn, chunks: dict[str, list[list[float]]]) -> None:
    """Store one node per key, with one chunk per vector."""
    upsert_nodes(
        conn,
        [
            Node(
                id=node_id,
                kind=node_id.split(":")[0],
                external_id=node_id.split(":")[1],
                name=node_id,
                source_url="https://example.test",
            )
            for node_id in chunks
        ],
    )
    upsert_node_chunks(
        conn,
        [
            {"node_id": node_id, "chunk_ix": ix, "text": "t", "embedding": str(vector)}
            for node_id, vectors in chunks.items()
            for ix, vector in enumerate(vectors)
        ],
    )


def _search(
    conn,
    limit: int = 10,
    exclude: frozenset[str] = frozenset(),
    config: RetrievalConfig = NAIVE,
    target_kind: str = "technique",
) -> RetrievalResult:
    query = RetrievalQuery(
        text="a flaw in a web server", target_kind=target_kind, limit=limit, exclude_ids=exclude
    )
    return retrieve(conn, query, config, Resources(encoder=RecordingEncoder()))


def _ids(result: RetrievalResult) -> list[str]:
    return [r.node_id for r in result.ranking]


def test_nodes_are_ranked_nearest_first(conn):
    _plant(
        conn,
        {
            "technique:T0001": [_at(0.2)],
            "technique:T0002": [_at(0.9)],
            "technique:T0003": [_at(0.5)],
        },
    )
    result = _search(conn)
    assert _ids(result) == ["technique:T0002", "technique:T0003", "technique:T0001"]
    scores = [r.score for r in result.ranking]
    assert scores == sorted(scores, reverse=True)


def test_other_kinds_of_node_stay_in_the_ranking(conn):
    """Filtering to the kind asked for would make the naive baseline stronger than naive
    vector search really is."""
    _plant(conn, {"technique:T0001": [_at(0.5)], "mitigation:M0001": [_at(0.9)]})
    assert _ids(_search(conn)) == ["mitigation:M0001", "technique:T0001"]


def test_a_node_is_ranked_once_by_its_best_chunk(conn):
    """Averaging would punish a long description for its off-topic parts, and summing would
    reward it for being long. The second node catches a sum, the first an average."""
    _plant(
        conn,
        {
            "technique:T0001": [_at(0.0), _at(0.9)],
            "technique:T0002": [_at(0.5), _at(0.5), _at(0.5)],
            "technique:T0003": [_at(0.6)],
        },
    )
    assert _ids(_search(conn)) == ["technique:T0001", "technique:T0003", "technique:T0002"]


def test_vector_length_does_not_affect_the_ranking(conn):
    """Cosine compares direction only. An inner product would put the long vector first."""
    _plant(conn, {"technique:T0001": [_at(0.5, length=10.0)], "technique:T0002": [_at(0.9)]})
    assert _ids(_search(conn)) == ["technique:T0002", "technique:T0001"]


def test_equal_scores_are_ordered_by_id_the_same_way_everywhere(conn):
    """The database's own collation ignores the dot, which would put T10590 first on one
    machine and second on another. Python sorts these by byte, so the query must too."""
    tied = ["technique:T10590", "technique:T1059.001", "technique:T1059"]
    _plant(conn, {node_id: [_at(0.7)] for node_id in tied})
    assert _ids(_search(conn)) == sorted(tied)


def test_an_excluded_node_is_replaced_not_just_removed(conn):
    """A CVE's own node is the best match for its own description. Dropping it after the cut
    would leave that query one result short of every other."""
    _plant(
        conn,
        {
            "cve:CVE-2021-44228": [_at(1.0)],
            "technique:T0001": [_at(0.8)],
            "technique:T0002": [_at(0.6)],
            "technique:T0003": [_at(0.4)],
        },
    )
    result = _search(conn, limit=2, exclude=frozenset({"cve:CVE-2021-44228"}))
    assert _ids(result) == ["technique:T0001", "technique:T0002"]


def test_search_is_exact_beyond_what_the_approximate_index_returns(conn):
    """The HNSW index returns at most 40 rows by default and its order depends on how it was
    built, so a search that used it would come back short here."""
    planted = {f"technique:T{i:04d}": [_at(1.0 - i / 100)] for i in range(60)}
    _plant(conn, planted)
    assert _ids(_search(conn, limit=50)) == sorted(planted)[:50]


def test_only_the_query_text_is_encoded_once_and_unchanged(conn):
    _plant(conn, {"technique:T0001": [_at(0.5)]})
    encoder = RecordingEncoder()
    query = RetrievalQuery(text="a flaw in a web server", target_kind="technique", limit=5)
    retrieve(conn, query, NAIVE, Resources(encoder=encoder))
    assert encoder.calls == [["a flaw in a web server"]]


def test_the_result_says_which_stages_ran_and_claims_no_path(conn):
    """No graph was used, so there is no path and nobody looked for an anchor. That is
    None, not an empty path or an anchor search that found nothing."""
    _plant(conn, {"technique:T0001": [_at(0.5)], "technique:T0002": [_at(0.4)]})
    result = _search(conn)
    assert [(s.name, s.candidates) for s in result.stages] == [("encode", None), ("dense", 2)]
    assert all(s.seconds >= 0 for s in result.stages)
    assert result.anchors is None
    assert all(r.path is None for r in result.ranking)


def test_two_identical_searches_give_equal_results(conn):
    _plant(conn, {f"technique:T{i:04d}": [_at(0.5)] for i in range(5)})
    assert _search(conn) == _search(conn)


# --- searching only the kind asked for -----------------------------------------------

MIXED = {
    "software:S0001": [_at(0.9)],
    "mitigation:M0001": [_at(0.8)],
    "technique:T0001": [_at(0.7)],
    "mitigation:M0002": [_at(0.6)],
    "technique:T0002": [_at(0.5)],
}


@pytest.mark.parametrize(
    ("target_kind", "expected"),
    [
        ("technique", ["technique:T0001", "technique:T0002"]),
        ("mitigation", ["mitigation:M0001", "mitigation:M0002"]),
    ],
)
def test_the_filter_follows_the_kind_the_query_asks_for(conn, target_kind, expected):
    """Some questions ask for mitigations or groups. A filter fixed to techniques would score
    zero on those however good the search was."""
    _plant(conn, MIXED)
    assert _ids(_search(conn, config=FILTERED, target_kind=target_kind)) == expected


def test_the_filter_applies_before_the_ranking_is_cut(conn):
    """The two nearest nodes are other kinds. Filtering after the cut would return nothing."""
    _plant(conn, MIXED)
    assert _ids(_search(conn, limit=2, config=FILTERED)) == ["technique:T0001", "technique:T0002"]


def test_the_filter_changes_which_nodes_are_ranked_and_nothing_else(conn):
    """The two baselines must differ by the filter alone, so the techniques keep the same
    order and the same scores in both."""
    _plant(conn, MIXED)
    naive, filtered = _search(conn), _search(conn, config=FILTERED)
    assert filtered.ranking == tuple(r for r in naive.ranking if r.node_id.startswith("technique:"))
    assert [s.name for s in filtered.stages] == [s.name for s in naive.stages]
