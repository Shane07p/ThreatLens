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

from threatlens.graph.store import nearest_nodes
from threatlens.retrieval.embed import Encoder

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
    """

    name: str
    filter_to_target: bool = False


@dataclass(frozen=True)
class Resources:
    """What is expensive to load. The caller loads it once and passes it to every query."""

    encoder: Encoder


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

    Raises ValueError for a query with no text. It would still encode to a vector and
    return a normal-looking ranking that means nothing.
    """
    if not query.text.strip():
        raise ValueError("the query has no text to search for")

    start = perf_counter()
    embedding = resources.encoder.encode([query.text])[0]
    encoded = perf_counter()
    kind = query.target_kind if config.filter_to_target else None
    found = nearest_nodes(conn, embedding, query.limit, query.exclude_ids, kind)
    searched = perf_counter()

    logger.debug("config %s: dense search found %d nodes", config.name, len(found))
    return RetrievalResult(
        ranking=tuple(RankedNode(node_id, score) for node_id, score in found),
        anchors=None,
        stages=(
            Stage("encode", None, encoded - start),
            Stage("dense", len(found), searched - encoded),
        ),
    )
