"""Evaluation metric tests.

Table-driven against hand-computed values. Every row of the ablation table
runs through these same functions — if the math is wrong here, every
measured number is wrong.
"""

import pytest

from threatlens.eval.metrics import (
    Step,
    citation_validity,
    claim_coverage,
    hit_at_k,
    path_correct,
    path_shape_valid,
    recall_at_k,
    reciprocal_rank,
)
from threatlens.models import Edge

# ---- hit@k, recall@k, reciprocal rank ----


@pytest.mark.parametrize(
    "predicted,gold,k,hit,recall",
    [
        (["T1190", "T1059"], {"T1190"}, 1, 1.0, 1.0),  # gold at rank 1
        (["T1059", "T1190"], {"T1190"}, 1, 0.0, 0.0),  # gold at rank 2, k=1 misses
        (["T1059", "T1190"], {"T1190"}, 2, 1.0, 1.0),  # gold at rank 2, k=2 catches
        (["T1190", "X", "Y"], {"T1190", "T1059"}, 3, 1.0, 1 / 2),  # one of two found
        (["T1190", "X", "Y"], {"T1190", "T1059", "T1078"}, 3, 1.0, 1 / 3),  # one of three
        (["T1190", "T1059"], {"T1190", "T1059"}, 2, 1.0, 1.0),  # all found
        (["T1190", "T1059"], {"T1190", "T1059"}, 1, 1.0, 1 / 2),  # k smaller than gold
        (["T1190"], {"T1190"}, 999, 1.0, 1.0),  # k past the end of the ranking
        (["T1190"], {"T1190"}, 0, 0.0, 0.0),  # k=0 looks at nothing
        (["T1059.001"], {"T1059"}, 1, 0.0, 0.0),  # exact match: a sub-technique is not its parent
    ],
)
def test_hit_and_recall_at_k(predicted, gold, k, hit, recall):
    assert hit_at_k(predicted, gold, k) == pytest.approx(hit)
    assert recall_at_k(predicted, gold, k) == pytest.approx(recall)


@pytest.mark.parametrize(
    "predicted,gold,expected",
    [
        (["T1190"], {"T1190"}, 1.0),  # rank 1 → 1/1
        (["T1059", "T1190"], {"T1190"}, 0.5),  # rank 2 → 1/2
        (["T1059", "T1078", "T1190"], {"T1190"}, 1 / 3),  # rank 3 → 1/3
        (["T1059", "T1190", "T1078"], {"T1190", "T1078"}, 0.5),  # the earliest hit counts
        (["T1059"], {"T1190"}, 0.0),  # no hit
    ],
)
def test_reciprocal_rank(predicted, gold, expected):
    assert reciprocal_rank(predicted, gold) == pytest.approx(expected)


def test_repeated_chunks_of_one_technique_do_not_fill_the_top_k():
    """Retrieval ranks chunks, and one technique can own several. Counting each chunk as a
    position would push every other technique down and score a good ranking as a miss."""
    predicted = ["T1059", "T1059", "T1059", "T1190"]
    assert hit_at_k(predicted, {"T1190"}, 2) == 1.0
    assert recall_at_k(predicted, {"T1190"}, 2) == 1.0
    assert reciprocal_rank(predicted, {"T1190"}) == pytest.approx(0.5)


def test_a_repeated_gold_technique_is_found_once():
    assert recall_at_k(["T1190", "T1190"], {"T1190", "T1059"}, 2) == pytest.approx(0.5)


def test_an_empty_ranking_is_a_miss_not_a_skipped_query():
    """A query with no anchor retrieves nothing. It scores 0.0 and stays in the average;
    dropping it would reward a configuration for failing to answer."""
    assert hit_at_k([], {"T1190"}, 5) == 0.0
    assert recall_at_k([], {"T1190"}, 5) == 0.0
    assert reciprocal_rank([], {"T1190"}) == 0.0


# ---- path_shape_valid ----


@pytest.mark.parametrize(
    "path,kinds,expected",
    [
        (["cve:X", "technique:T1190", "tactic:TA0001"], ["cve", "technique", "tactic"], True),
        (["technique:T1190", "cve:X", "tactic:TA0001"], ["cve", "technique", "tactic"], False),
        (["cve:X"], ["cve", "technique"], False),
        (["technique:T1190"], ["technique"], True),
        ([], [], True),
    ],
)
def test_path_shape_valid(path, kinds, expected):
    assert path_shape_valid(path, kinds) is expected


# ---- path_correct ----

CVE, TECHNIQUE, TACTIC, ACTOR = "cve:CVE-1", "technique:T1190", "tactic:TA0001", "actor:G0007"
OTHER_TECHNIQUE = "technique:T1059"

STORED = [
    Edge(CVE, TECHNIQUE, "ENABLES", "test"),
    Edge(TECHNIQUE, TACTIC, "BELONGS_TO", "test"),
    Edge(ACTOR, TECHNIQUE, "USES", "test"),
    Edge(TECHNIQUE, OTHER_TECHNIQUE, "CHAINS_TO", "test"),
]
TO_TACTIC = [Step("ENABLES"), Step("BELONGS_TO")]


def test_path_correct_accepts_a_path_over_stored_edges():
    assert path_correct([CVE, TECHNIQUE, TACTIC], TO_TACTIC, STORED) is True


def test_path_correct_rejects_a_fabricated_path_with_a_valid_shape():
    """The bug: only the id prefixes were checked, so nodes that do not exist passed."""
    fabricated = ["cve:CVE-0000", "technique:T9999", "tactic:TA9999"]
    assert path_shape_valid(fabricated, ["cve", "technique", "tactic"]) is True
    assert path_correct(fabricated, TO_TACTIC, STORED) is False


@pytest.mark.parametrize(
    "path",
    [
        [CVE, OTHER_TECHNIQUE, TACTIC],  # every node is real, but neither hop is stored
        [CVE, TECHNIQUE, "tactic:TA9999"],  # only the last hop is made up
        ["cve:CVE-0000", TECHNIQUE, TACTIC],  # only the first hop is made up
        [CVE, TECHNIQUE],  # stops short of the expected chain
        [CVE, TECHNIQUE, TACTIC, TECHNIQUE],  # runs past it
        [],
    ],
)
def test_path_correct_rejects_a_path_the_graph_does_not_hold(path):
    assert path_correct(path, TO_TACTIC, STORED) is False


def test_path_correct_rejects_a_hop_over_the_wrong_edge_kind():
    assert path_correct([TECHNIQUE, OTHER_TECHNIQUE], [Step("SUBTECHNIQUE_OF")], STORED) is False


def test_path_correct_checks_direction():
    """Both ends are techniques, so the shape cannot tell the two directions apart."""
    assert path_correct([TECHNIQUE, OTHER_TECHNIQUE], [Step("CHAINS_TO")], STORED) is True
    assert path_correct([OTHER_TECHNIQUE, TECHNIQUE], [Step("CHAINS_TO")], STORED) is False


def test_path_correct_follows_a_reverse_step_against_the_stored_direction():
    """ "Which groups use this technique" reads USES (actor -> technique) backwards."""
    path = [CVE, TECHNIQUE, ACTOR]
    assert path_correct(path, [Step("ENABLES"), Step("USES", reverse=True)], STORED) is True
    assert path_correct(path, [Step("ENABLES"), Step("USES")], STORED) is False


def test_path_correct_needs_at_least_one_hop():
    """A single node is not a traversal, however real the node is."""
    assert path_correct([TECHNIQUE], [], STORED) is False


# ---- claim_coverage and citation_validity ----


@pytest.mark.parametrize(
    "citations_per_claim,expected",
    [
        ([["a"], ["b", "c"]], 1.0),  # every claim cites something
        ([["a"], []], 1 / 2),  # one claim carries nothing
        ([["a", "b", "c"], [], []], 1 / 3),  # many citations on one claim count once
        ([[]], 0.0),
    ],
)
def test_claim_coverage(citations_per_claim, expected):
    assert claim_coverage(citations_per_claim) == pytest.approx(expected)


@pytest.mark.parametrize(
    "cited,evidence,expected",
    [
        (["a", "b"], {"a", "b"}, 1.0),
        (["a", "x"], {"a"}, 1 / 2),
        (["x"], {"a"}, 0.0),
        (["a"], set(), 0.0),  # cited something, but no evidence was shown
        (["a", "a", "x"], {"a"}, 2 / 3),  # each marker counts, repeats included
    ],
)
def test_citation_validity(cited, evidence, expected):
    assert citation_validity(cited, evidence) == pytest.approx(expected)


def test_coverage_and_validity_are_different_failures():
    """One answer leaves a claim uncited; the other cites a node it was never shown. The
    old single metric saw only the second."""
    uncited = [["a"], []]
    assert claim_coverage(uncited) == pytest.approx(0.5)
    assert citation_validity([c for claim in uncited for c in claim], {"a"}) == 1.0

    invented = [["a"], ["x"]]
    assert claim_coverage(invented) == 1.0
    assert citation_validity([c for claim in invented for c in claim], {"a"}) == pytest.approx(0.5)


def test_an_answer_that_asserts_nothing_has_no_score():
    """It used to score a perfect 1.0, so an empty answer looked fully grounded."""
    assert claim_coverage([]) is None
    assert citation_validity([], {"a"}) is None
