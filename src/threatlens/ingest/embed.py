"""Split node text into chunks, embed them, and write them to node_chunks.

Runs offline, after the graph is loaded. Searching the result belongs to `retrieval/`, which
only reads.
"""

from __future__ import annotations

import logging
import re
from bisect import bisect_left
from collections.abc import Callable

from sqlalchemy.engine import Connection

from threatlens.graph.store import nodes_with_descriptions, replace_node_chunks
from threatlens.retrieval.embed import Encoder

log = logging.getLogger(__name__)

_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+|\n+")


def chunk_text(
    text: str, max_tokens: int, token_spans: Callable[[str], list[tuple[int, int]]]
) -> list[str]:
    """Split text into pieces the model can read whole, as slices of the original.

    The model drops whatever exceeds its limit without an error, so every chunk is at most
    `max_tokens` long, counted by the model's own tokenizer. `token_spans` is that tokenizer:
    it returns the (start, end) position of each token in a text.

    A chunk ends at the last sentence that fits. A sentence longer than the limit is cut
    between words, and a word longer than the limit wherever it has to be. A chunk starts by
    repeating the last sentence of the one before it, unless that leaves no room for the next
    sentence.

    Returns no chunks for text with no tokens. Raises ValueError if `max_tokens` is below 1.
    """
    if max_tokens < 1:
        raise ValueError(f"no room for any text: max_tokens is {max_tokens}")

    spans = token_spans(text)
    total = len(spans)
    starts = [start for start, _ in spans]
    # Positions are token indexes: a chunk is the tokens from `begin` up to, not including, `end`.
    sentences = sorted({bisect_left(starts, m.end()) for m in _SENTENCE_BREAK.finditer(text)})
    words = [i for i in range(1, total) if spans[i - 1][1] < spans[i][0]]

    def piece(begin: int, end: int) -> str:
        return text[spans[begin][0] : spans[end - 1][1]]

    chunks: list[str] = []
    begin = 0
    while begin < total:
        end = min(begin + max_tokens, total)
        if end < total:
            for breaks in (sentences, words):
                fitting = [i for i in breaks if begin < i <= end]
                if fitting:
                    end = fitting[-1]
                    break
        # Cutting inside a word changes how the tokenizer splits what is left of it, so a
        # piece can have more tokens than it had as part of the whole text.
        while end - begin > 1 and len(token_spans(piece(begin, end))) > max_tokens:
            end -= 1
        chunks.append(piece(begin, end))

        next_break = next((i for i in sentences if i > end), total)
        repeated = [i for i in sentences if begin < i < end and next_break - i <= max_tokens]
        begin = repeated[-1] if repeated and end < total else end

    return chunks


def embed_nodes(conn: Connection, encoder: Encoder, *, batch_size: int = 256) -> tuple[int, int]:
    """Embed the text of every node that has any, and make node_chunks match it exactly.

    Every chunk starts with its node's name, so the later parts of a long description still
    say what they are about. The table is replaced as a whole: a node that lost its text, or
    now needs fewer chunks, leaves nothing behind to be found. Everything is encoded before
    anything is deleted.

    Returns (nodes_embedded, chunks_written).
    """
    pending: list[tuple[str, int, str]] = []
    n_nodes = 0
    for node in nodes_with_descriptions(conn):
        prefix = f"{node.name}: "
        room = encoder.max_tokens - len(encoder.token_spans(prefix))
        chunks = chunk_text(node.description or "", room, encoder.token_spans)
        n_nodes += bool(chunks)
        pending += [(node.id, ix, prefix + chunk) for ix, chunk in enumerate(chunks)]

    vectors: list[list[float]] = []
    for i in range(0, len(pending), batch_size):
        vectors += encoder.encode([chunk for _, _, chunk in pending[i : i + batch_size]])

    n_chunks = replace_node_chunks(
        conn,
        [
            {"node_id": node_id, "chunk_ix": ix, "text": chunk, "embedding": str(vector)}
            for (node_id, ix, chunk), vector in zip(pending, vectors, strict=True)
        ],
    )
    log.info("embedded %d nodes as %d chunks", n_nodes, n_chunks)
    return n_nodes, n_chunks
