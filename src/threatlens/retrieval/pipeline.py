"""The one entry point every retrieval configuration goes through.

Configurations are compared row by row, and a gap between two rows means something only if
both were called the same way with the same inputs. So there is one `retrieve`, and a
configuration can change nothing but which components it switches on.

Reads only, and never opens the holdout: whoever runs an evaluation passes in what has to
be hidden from a query.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from time import perf_counter

from sqlalchemy.engine import Connection

from threatlens.config import get_settings
from threatlens.graph.store import chunks_of, nearest_nodes
from threatlens.retrieval.bm25 import BM25Index
from threatlens.retrieval.embed import Encoder
from threatlens.retrieval.fusion import reciprocal_rank_fusion
from threatlens.retrieval.rerank import Reranker

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RetrievalQuery:
    """What is being asked, and what the answer may not use. The same for every configuration.

    `text` is what gets searched. For a CVE it is the description, never the id: matching
    an id string is not retrieval.
    `target_kind` is the kind of node being asked for, such as "technique". Only a
    configuration that filters uses it. Naive vector search ignores it on purpose.
    `limit` is the length of the ranking. Reciprocal rank depends on it, so every row of a
    table must use the same one.
    `exclude_ids` are never returned. A CVE's own node is the best match for its own
    description, and that is not a finding.
    `hidden_cves` are CVEs whose ENABLES edges must not be walked and which must not be used
    as anchors, because those edges are the answer being scored. Text search uses no edges.
    """

    text: str
    target_kind: str
    limit: int
    exclude_ids: frozenset[str] = frozenset()
    hidden_cves: frozenset[str] = frozenset()


@dataclass(frozen=True)
class RetrievalConfig:
    """Which components run. With none switched on, it is naive vector search.

    `filter_to_target` searches only nodes of the query's `target_kind`. It follows the query
    instead of always meaning techniques, because some questions ask for mitigations or groups.
    `lexical` adds keyword search and fuses the two rankings.
    `rerank` reorders the first `rerank_candidates` of the ranking with a cross-encoder.
    """

    name: str
    filter_to_target: bool = False
    lexical: bool = False
    rerank: bool = False


@dataclass(frozen=True)
class Resources:
    """What is expensive to load. The caller loads it once and passes it to every query.

    Only the encoder is always needed. A configuration that switches on a component whose
    resource is missing is refused."""

    encoder: Encoder
    lexical: BM25Index | None = None
    reranker: Reranker | None = None


@dataclass(frozen=True)
class RankedNode:
    """One result. `score` is comparable only within one ranking, since each configuration
    ends on a different scale. `path` runs from the anchor to this node, and is None when no
    graph was used."""

    node_id: str
    score: float
    path: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Stage:
    """One step that ran. `candidates` is how many nodes came out of it, or None for a step
    that does not produce any. `seconds` is left out of comparisons, so two runs of a
    deterministic configuration are equal."""

    name: str
    candidates: int | None
    seconds: float = field(compare=False)


@dataclass(frozen=True)
class RetrievalResult:
    """`ranking` is best first, one entry per node, ties in id order. `anchors` is None when
    the configuration does not look for any, and empty when it looked and found none.
    `stages` lists only the steps that ran, in order."""

    ranking: tuple[RankedNode, ...]
    anchors: tuple[str, ...] | None
    stages: tuple[Stage, ...]


def retrieve(
    conn: Connection, query: RetrievalQuery, config: RetrievalConfig, resources: Resources
) -> RetrievalResult:
    """Rank nodes for a query.

    The query is encoded exactly as given, with no instruction prefix. The encoder cuts off
    text past its token limit, so only the start of a very long description is searched.

    Rankings are fused whole and cut to `limit` at the end. Cutting each one first would let
    `limit` change the order of what is returned.

    Reranking reorders the first `rerank_candidates` of that ranking and is the last step.
    Nodes below them are never reranked, so they cannot be lifted.

    Raises ValueError for a query with no text, which would still encode to a vector and
    return a normal-looking ranking that means nothing, for a configuration whose
    resources were not loaded, and for a reranked ranking longer than what was reranked:
    past that point there is no reranker score to order by.
    """
    if not query.text.strip():
        raise ValueError("the query has no text to search for")
    if config.lexical and resources.lexical is None:
        raise ValueError(f"config {config.name} needs a BM25 index, and none was loaded")
    if config.rerank and resources.reranker is None:
        raise ValueError(f"config {config.name} needs a reranker, and none was loaded")
    candidates = get_settings().rerank_candidates if config.rerank else query.limit
    if query.limit > candidates:
        raise ValueError(
            f"config {config.name} reranks {candidates} candidates, "
            f"so it cannot return a ranking of {query.limit}"
        )

    stages: list[Stage] = []
    started = perf_counter()

    def finish(name: str, candidates: int | None) -> None:
        nonlocal started
        now = perf_counter()
        stages.append(Stage(name, candidates, now - started))
        logger.debug("config %s, stage %s: %s candidates", config.name, name, candidates)
        started = now

    kind = query.target_kind if config.filter_to_target else None

    embedding = resources.encoder.encode([query.text])[0]
    finish("encode", None)
    depth = None if config.lexical else candidates
    found = nearest_nodes(conn, embedding, depth, query.exclude_ids, kind)
    finish("dense", len(found))

    if config.lexical and resources.lexical is not None:
        matched = resources.lexical.search(query.text, kind=kind, exclude=query.exclude_ids)
        finish("lexical", len(matched))
        rankings = [[node_id for node_id, _ in ranking] for ranking in (found, matched)]
        found = reciprocal_rank_fusion(rankings, get_settings().rrf_k)
        finish("fuse", len(found))

    if config.rerank and resources.reranker is not None:
        head = chunks_of(conn, [node_id for node_id, _ in found[:candidates]])
        found = resources.reranker.rank(query.text, head)
        finish("rerank", len(found))

    return RetrievalResult(
        ranking=tuple(RankedNode(node_id, score) for node_id, score in found[: query.limit]),
        anchors=None,
        stages=tuple(stages),
    )
