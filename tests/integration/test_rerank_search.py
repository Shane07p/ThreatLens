"""Row D's component: a reranker reorders the candidates the earlier stages found."""

from __future__ import annotations

import math
import os
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from threatlens.graph.store import get_engine, init_schema, upsert_node_chunks, upsert_nodes
from threatlens.models import Node
from threatlens.retrieval import pipeline
from threatlens.retrieval.bm25 import load_bm25_index
from threatlens.retrieval.embed import EMBEDDING_DIM
from threatlens.retrieval.pipeline import (
    Resources,
    RetrievalConfig,
    RetrievalQuery,
    RetrievalResult,
    retrieve,
)
from threatlens.retrieval.rerank import Reranker

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(not os.getenv("THREATLENS_TEST_DSN"), reason="no THREATLENS_TEST_DSN"),
    pytest.mark.usefixtures("configured_env"),
]

HYBRID = RetrievalConfig(name="B", filter_to_target=True, lexical=True)
RERANKED = RetrievalConfig(name="B+rerank", filter_to_target=True, lexical=True, rerank=True)


def _at(similarity: float) -> list[float]:
    """A vector with this cosine similarity to the query vector."""
    return [similarity, math.sqrt(1 - similarity**2), *([0.0] * (EMBEDDING_DIM - 2))]


class QueryEncoder:
    def encode(self, texts: list[str]) -> list[list[float]]:
        return [_at(1.0) for _ in texts]


class FavouriteScorer:
    """Scores one text above every other, and records the texts it was asked about."""

    def __init__(self, favourite: str) -> None:
        self.favourite = favourite
        self.texts: list[str] = []

    def score(self, pairs: list[tuple[str, str]]) -> list[float]:
        self.texts.extend(chunk for _, chunk in pairs)
        return [1.0 if chunk == self.favourite else 0.0 for _, chunk in pairs]


@pytest.fixture(scope="module")
def engine():
    eng = get_engine(os.environ["THREATLENS_TEST_DSN"])
    init_schema(eng)
    return eng


# Keyword search puts T0003 first. T0002's second chunk is the one the reranker favours.
CHUNKS = {
    "cve:CVE-2021-34527": [("spooler flaw", 1.0)],
    "technique:T0001": [("loading a library", 0.9)],
    "technique:T0002": [("running a script", 0.8), ("the answer", 0.1)],
    "technique:T0003": [("abusing the spooler", 0.7)],
    **{f"technique:T1{i:03d}": [(f"filler{i}", 0.5 - i / 100)] for i in range(10)},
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
                {"node_id": node_id, "chunk_ix": ix, "text": words, "embedding": str(_at(sim))}
                for node_id, chunks in CHUNKS.items()
                for ix, (words, sim) in enumerate(chunks)
            ],
        )
        yield c


def _search(
    conn,
    config: RetrievalConfig,
    scorer: FavouriteScorer | None = None,
    limit: int = 13,
    exclude: str = "cve:CVE-2021-34527",
) -> RetrievalResult:
    query = RetrievalQuery(
        text="print spooler flaw",
        target_kind="technique",
        limit=limit,
        exclude_ids=frozenset({exclude}),
    )
    resources = Resources(
        encoder=QueryEncoder(),
        lexical=load_bm25_index(conn),
        reranker=Reranker(scorer or FavouriteScorer("the answer")),
    )
    return retrieve(conn, query, config, resources)


def _ids(result: RetrievalResult) -> list[str]:
    return [r.node_id for r in result.ranking]


def test_the_reranker_decides_the_order(conn):
    assert _ids(_search(conn, HYBRID))[0] == "technique:T0003"
    assert _ids(_search(conn, RERANKED))[0] == "technique:T0002"


def test_reranking_reorders_the_candidates_and_never_adds_or_drops_one(conn):
    hybrid, reranked = _ids(_search(conn, HYBRID)), _ids(_search(conn, RERANKED))
    assert len(reranked) == len(set(reranked)) == 13
    assert set(reranked) == set(hybrid)


def test_a_node_is_scored_on_every_one_of_its_chunks(conn):
    """T0002's matching text is its second chunk. Scoring only the first would miss it."""
    scorer = FavouriteScorer("the answer")
    _search(conn, RERANKED, scorer)
    assert {"running a script", "the answer"} <= set(scorer.texts)


def test_only_the_top_candidates_are_reranked(conn, monkeypatch):
    """The reranker is the slowest step, so it sees only the first few candidates. A node
    below them cannot be lifted, however well it would score."""
    monkeypatch.setattr(
        pipeline, "get_settings", lambda: SimpleNamespace(rrf_k=60, rerank_candidates=3)
    )
    top = _ids(_search(conn, HYBRID, limit=3))
    scorer = FavouriteScorer("filler9")
    reranked = _ids(_search(conn, RERANKED, scorer, limit=3))
    assert set(reranked) == set(top)
    assert "filler9" not in scorer.texts


def test_an_excluded_node_is_not_brought_back_by_the_reranker(conn):
    """T0002 is the reranker's favourite, so only the exclusion keeps it out."""
    assert "technique:T0002" not in _ids(_search(conn, RERANKED, exclude="technique:T0002"))


def test_the_stages_show_how_many_candidates_were_reranked(conn):
    result = _search(conn, RERANKED, limit=5)
    assert [(s.name, s.candidates) for s in result.stages] == [
        ("encode", None),
        ("dense", 13),
        ("lexical", 1),
        ("fuse", 13),
        ("rerank", 13),
    ]
    assert len(result.ranking) == 5
