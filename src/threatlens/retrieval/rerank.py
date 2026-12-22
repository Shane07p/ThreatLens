"""Reorder candidates with a cross-encoder.

Vector search compares a query and a text that were each encoded alone. A cross-encoder
reads the two together, so it can see which words of the query the text answers. It is too
slow to score every node, so it only reorders the first candidates the earlier stages found.

The model is a protocol, like the encoder: tests inject a stub, and load_reranker() is the
only place that touches real weights.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

MODEL_NAME = "BAAI/bge-reranker-base"

# A commit, not a branch: weights updated upstream would change every reranked number.
MODEL_REVISION = "2cfc18c9415c912f9d8155881c133215df768a70"

# The files that decide what the model computes. All of them have to be in the local cache
# before it is trusted to load without the network.
MODEL_FILES = (
    "config.json",
    "model.safetensors",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
)


class PairScorer(Protocol):
    """Anything that scores (query, text) pairs. Higher is more relevant; the scale is the
    scorer's own."""

    def score(self, pairs: list[tuple[str, str]]) -> list[float]: ...


class Reranker:
    """Ranks nodes by how well their text answers a query.

    Load it once and pass it to every query. Scores are kept by (query, node id), so a node
    already scored for a query is not scored again.
    """

    def __init__(self, scorer: PairScorer) -> None:
        self._scorer = scorer
        self._scores: dict[tuple[str, str], float] = {}

    def rank(self, query: str, chunks: Sequence[tuple[str, str]]) -> list[tuple[str, float]]:
        """Every node in `chunks`, given as (node id, text), as (node id, score).

        Best first, ties in id order. A node scores as its single best chunk, as in vector
        and keyword search, so all of a node's chunks have to be passed together.
        """
        todo = [
            (node_id, chunk) for node_id, chunk in chunks if (query, node_id) not in self._scores
        ]
        fresh: dict[str, float] = {}
        if todo:
            scores = self._scorer.score([(query, chunk) for _, chunk in todo])
            for (node_id, _), score in zip(todo, scores, strict=True):
                fresh[node_id] = max(score, fresh.get(node_id, score))
        for node_id, score in fresh.items():
            self._scores[query, node_id] = score

        nodes = {node_id for node_id, _ in chunks}
        ranking = [(node_id, self._scores[query, node_id]) for node_id in nodes]
        return sorted(ranking, key=lambda pair: (-pair[1], pair[0]))


def is_cached() -> bool:
    """Whether every file of the pinned revision is in the local cache."""
    from huggingface_hub import try_to_load_from_cache

    return all(
        isinstance(try_to_load_from_cache(MODEL_NAME, name, revision=MODEL_REVISION), str)
        for name in MODEL_FILES
    )


def load_reranker() -> Reranker:
    """Load the real cross-encoder (CPU only).

    Expensive — call once and pass the result around. Always the same pinned revision.
    Downloads it the first time, and makes no network request once the local copy is
    complete.

    Scores are the model's raw output, before the sigmoid. The order is the same, but the
    sigmoid rounds clearly irrelevant texts to nearly equal numbers, which would turn their
    order into a tie broken by node id.

    A query and a text that together pass 512 tokens are cut to fit.
    """
    import torch
    from sentence_transformers import CrossEncoder

    model = CrossEncoder(
        MODEL_NAME, revision=MODEL_REVISION, device="cpu", local_files_only=is_cached()
    )
    identity = torch.nn.Identity()

    class _Scorer:
        def score(self, pairs: list[tuple[str, str]]) -> list[float]:
            scores = model.predict(pairs, activation_fn=identity, show_progress_bar=False)
            return [float(s) for s in scores]

    return Reranker(_Scorer())
