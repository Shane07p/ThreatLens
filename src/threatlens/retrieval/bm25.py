"""Lexical search over the same chunks the vector search uses.

An embedding knows that two texts are about similar things. It is weak on the exact words
that often settle a question in this domain: a product name, a protocol, a file name.

What the scores depend on, so a run can be repeated:

- Tokens: lower-cased runs of letters and digits. Ids such as T1059.001 and CVE-2019-1942
  stay whole, because splitting them would match every sub-technique of T1059 and every CVE
  of 2019. No stemming, and no stopword list.
- BM25 (Okapi) with k1 = 1.5 and b = 0.75, the defaults of `rank-bm25`.
- epsilon = 0, which is not the default. A word found in more than half of the chunks gets
  no weight. With the default of 0.25 it gets a quarter of the average weight, which is more
  than a word found in just under half of them.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence

from rank_bm25 import BM25Okapi
from sqlalchemy.engine import Connection

from threatlens.graph.store import all_chunks

K1 = 1.5
B = 0.75
EPSILON = 0.0

# Ids first, so that the plain-word pattern does not take them apart.
_TOKEN = re.compile(
    r"(?:cve-\d{4}-\d{4,}|t\d{4}(?:\.\d{3})?|(?:ta|m|g|s)\d{4})(?![^\W_])|[^\W_]+",
)


def tokenize(text: str) -> list[str]:
    """Split text into the words BM25 counts. Queries and chunks go through the same one."""
    return _TOKEN.findall(text.lower())


class BM25Index:
    """Word counts for every chunk. Building it reads the whole collection, so build it once
    and pass it to every query."""

    def __init__(self, chunks: Sequence[tuple[str, str, str]]) -> None:
        """`chunks` are (node id, node kind, text). Raises ValueError when there are none."""
        if not chunks:
            raise ValueError("there are no chunks to index; run 'threatlens embed' first")
        self._nodes = [(node_id, kind) for node_id, kind, _ in chunks]
        self._bm25 = BM25Okapi(
            [tokenize(text) for _, _, text in chunks], k1=K1, b=B, epsilon=EPSILON
        )

    def search(
        self,
        text: str,
        *,
        kind: str | None = None,
        exclude: Collection[str] = (),
        within: Collection[str] | None = None,
    ) -> list[tuple[str, float]]:
        """Every node that shares a meaningful word with `text`, as (node id, score).

        Best first, ties in id order. A node scores as its single best chunk. `kind`,
        `exclude` and `within` limit which nodes are returned, never how they score: word
        counts always come from the whole collection.

        A node that shares no word is left out. It has no rank, and a tie between all of them
        would put them in id order as if that meant something.
        """
        best: dict[str, float] = {}
        for (node_id, node_kind), score in zip(
            self._nodes, self._bm25.get_scores(tokenize(text)).tolist(), strict=True
        ):
            if (
                score > best.get(node_id, 0.0)
                and (kind is None or node_kind == kind)
                and (within is None or node_id in within)
                and node_id not in exclude
            ):
                best[node_id] = score
        return sorted(best.items(), key=lambda item: (-item[1], item[0]))


def load_bm25_index(conn: Connection) -> BM25Index:
    """Build the index from the chunks in the database."""
    return BM25Index(all_chunks(conn))
