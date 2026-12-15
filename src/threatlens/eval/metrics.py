"""Retrieval and grounding metrics.

Pure functions — no pipeline, no LLM, no I/O. They exist before any retrieval
code so that the naive baseline and the full system are scored by the exact same
functions. A baseline measured with throwaway code and compared against harness
output later is not a comparison, and the headline claim rests on that comparison
being real.

Every function here is deliberately deterministic: the ablation table must be
reproducible without an API call.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass

from threatlens.models import Edge


@dataclass(frozen=True)
class Step:
    """One hop a path is expected to take.

    `reverse` means the walk follows the stored edge dst -> src, like `reverse_kinds` in
    `traverse`: technique -> actor reads `USES`, which is stored actor -> technique.
    """

    edge_kind: str
    reverse: bool = False


def _unique(predicted: Sequence[str]) -> list[str]:
    """Keep each id at its best rank. Retrieval ranks chunks, and several chunks of one
    technique must not take several places in the top k."""
    return list(dict.fromkeys(predicted))


def hit_at_k(predicted: Sequence[str], gold: set[str], k: int) -> float:
    """1.0 if any gold item appears in the top-k unique predictions, else 0.0.

    This is a per-query binary: did the system surface a correct answer
    within its top k? The ablation table averages this over the holdout.
    """
    return 1.0 if gold.intersection(_unique(predicted)[:k]) else 0.0


def recall_at_k(predicted: Sequence[str], gold: set[str], k: int) -> float:
    """Fraction of the gold items that appear in the top-k unique predictions.

    Finding one of three gold techniques scores 1/3 here and 1.0 on `hit_at_k`. A query
    with more than k gold items cannot reach 1.0.

    Returns 0.0 when there is no gold, so an unscoreable query never counts as a success.
    """
    if not gold:
        return 0.0
    return len(gold.intersection(_unique(predicted)[:k])) / len(gold)


def reciprocal_rank(predicted: Sequence[str], gold: set[str]) -> float:
    """1/rank of the first correct unique prediction, for one query.

    MRR is the mean of this over every query, misses included.

    Returns 0.0 if no prediction matches any gold item.
    """
    for index, item in enumerate(_unique(predicted), start=1):
        if item in gold:
            return 1.0 / index
    return 0.0


def path_shape_valid(path: Sequence[str], expected_kinds: Sequence[str]) -> bool:
    """Does the path visit the expected sequence of node kinds?

    Reads only the id prefixes, so a path through nodes that do not exist passes as long
    as its ids look right. `path_correct` is the check that the path is real.

    Args:
        path: list of node IDs like ["cve:CVE-2021-44228", "technique:T1190", ...]
        expected_kinds: list of expected kind prefixes like ["cve", "technique", "tactic"]
    """
    if len(path) != len(expected_kinds):
        return False
    return all(
        node_id.split(":", 1)[0] == kind for node_id, kind in zip(path, expected_kinds, strict=True)
    )


def path_correct(path: Sequence[str], steps: Sequence[Step], edges: Iterable[Edge]) -> bool:
    """Does every hop of the path follow a stored edge of the expected kind and direction?

    Node recall alone does not demonstrate multi-hop retrieval; the *path* does. A system
    that finds T1190 by vector similarity scores on recall but fails here, because it
    never walked CVE -> technique -> tactic.

    Both ends of a stored edge exist, because the database enforces it, so a path made of
    stored edges cannot pass through an invented node. A path with no hops walked nothing
    and is not correct.

    Args:
        path: node IDs in the order they were visited
        steps: the expected hops, one fewer than the nodes in a correct path
        edges: edges read from the graph; those that join the path's nodes are enough
    """
    if not steps or len(path) != len(steps) + 1:
        return False
    stored = {(e.src, e.kind, e.dst) for e in edges}
    return all(
        ((b, step.edge_kind, a) if step.reverse else (a, step.edge_kind, b)) in stored
        for a, b, step in zip(path, path[1:], steps, strict=False)
    )


def claim_coverage(citations_per_claim: Sequence[Collection[str]]) -> float | None:
    """Fraction of claims that carry at least one citation. Target: 1.0.

    Says nothing about whether those citations resolve; that is `citation_validity`.

    Args:
        citations_per_claim: the node IDs each claim cites, empty for an uncited claim

    Returns None when there are no claims: an answer that asserts nothing has no score.
    """
    if not citations_per_claim:
        return None
    return sum(1 for cited in citations_per_claim if cited) / len(citations_per_claim)


def citation_validity(cited_ids: Sequence[str], evidence_ids: set[str]) -> float | None:
    """Fraction of citation markers that resolve to the evidence set. Target: 1.0.

    Every marker counts, repeats included. An unresolvable citation is a bug, not a style
    preference.

    Returns None when nothing was cited, so an uncited answer never reads as fully valid.
    """
    if not cited_ids:
        return None
    return sum(1 for c in cited_ids if c in evidence_ids) / len(cited_ids)
