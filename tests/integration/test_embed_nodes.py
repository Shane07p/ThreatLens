"""Writing embeddings: what is in node_chunks after a run has to match the nodes exactly."""

from __future__ import annotations

import os

import pytest
from sqlalchemy import text

from threatlens.graph.store import get_engine, init_schema, upsert_nodes
from threatlens.ingest.embed import embed_nodes
from threatlens.models import Node
from threatlens.retrieval.embed import StubEncoder

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(not os.getenv("THREATLENS_TEST_DSN"), reason="no THREATLENS_TEST_DSN"),
]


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


def _describe(conn, **descriptions: str | None) -> None:
    """Store one technique per argument, with that description."""
    upsert_nodes(
        conn,
        [
            Node(
                id=f"technique:{tid}",
                kind="technique",
                external_id=tid,
                name=f"Name {tid}",
                source_url="https://example.test",
                description=description,
            )
            for tid, description in descriptions.items()
        ],
    )


def _chunks(conn) -> list[tuple[str, int, str]]:
    rows = conn.execute(
        text("SELECT node_id, chunk_ix, text FROM node_chunks ORDER BY node_id, chunk_ix")
    )
    return [(r.node_id, r.chunk_ix, r.text) for r in rows]


def _sentences(n: int) -> str:
    return " ".join(f"Sentence {i} has a few words in it." for i in range(n))


def test_each_chunk_starts_with_the_name_of_its_node(conn):
    """The second half of a long description often never repeats what it is about."""
    _describe(conn, T0001="Short text.", T0002=_sentences(100))
    n_nodes, n_chunks = embed_nodes(conn, StubEncoder())
    stored = _chunks(conn)
    assert (n_nodes, n_chunks) == (2, len(stored))
    assert stored[0] == ("technique:T0001", 0, "Name T0001: Short text.")
    long = [(ix, t) for node_id, ix, t in stored if node_id == "technique:T0002"]
    assert [ix for ix, _ in long] == list(range(len(long))) and len(long) > 1
    assert all(t.startswith("Name T0002: ") for _, t in long)


def test_a_stored_chunk_fits_the_model_with_its_name_included(conn):
    """The name is part of what the model reads, so it uses up part of the limit. With no
    sentence to stop at, the first chunk fills the limit exactly."""
    _describe(conn, T0001="word " * 1000)
    encoder = StubEncoder()
    embed_nodes(conn, encoder)
    longest = max(len(encoder.token_spans(t)) for _, _, t in _chunks(conn))
    assert longest == encoder.max_tokens


def test_re_embedding_the_same_nodes_changes_nothing(conn):
    _describe(conn, T0001="Short text.", T0002=_sentences(100))
    embed_nodes(conn, StubEncoder())
    before = _chunks(conn)
    embed_nodes(conn, StubEncoder())
    assert _chunks(conn) == before


@pytest.mark.parametrize("gone", [None, "", " \n "])
def test_a_node_that_lost_its_text_loses_its_chunks(conn, gone):
    """They used to stay, so a search could match text the node no longer has."""
    _describe(conn, T0001="Old text.", T0002="Other text.")
    embed_nodes(conn, StubEncoder())
    _describe(conn, T0001=gone)
    assert embed_nodes(conn, StubEncoder()) == (1, 1)
    assert [node_id for node_id, _, _ in _chunks(conn)] == ["technique:T0002"]


def test_a_shorter_description_leaves_no_old_chunks_behind(conn):
    _describe(conn, T0001=_sentences(100))
    embed_nodes(conn, StubEncoder())
    _describe(conn, T0001="Short text.")
    embed_nodes(conn, StubEncoder())
    assert _chunks(conn) == [("technique:T0001", 0, "Name T0001: Short text.")]


def test_the_last_text_going_away_empties_the_table(conn):
    _describe(conn, T0001="Old text.")
    embed_nodes(conn, StubEncoder())
    _describe(conn, T0001=None)
    assert embed_nodes(conn, StubEncoder()) == (0, 0)
    assert _chunks(conn) == []


def test_a_run_that_fails_while_encoding_keeps_the_previous_chunks(conn):
    class Broken(StubEncoder):
        def encode(self, texts):
            raise RuntimeError("out of memory")

    _describe(conn, T0001="Old text.")
    embed_nodes(conn, StubEncoder())
    with pytest.raises(RuntimeError, match="out of memory"):
        embed_nodes(conn, Broken())
    assert len(_chunks(conn)) == 1


def test_every_text_is_encoded_whatever_the_batch_size(conn):
    """The last batch is usually not full."""
    _describe(conn, **{f"T{i:04d}": f"Text {i}." for i in range(5)})
    assert embed_nodes(conn, StubEncoder(), batch_size=2) == (5, 5)
    stored = conn.execute(text("SELECT count(DISTINCT embedding::text) FROM node_chunks"))
    assert stored.scalar_one() == 5
