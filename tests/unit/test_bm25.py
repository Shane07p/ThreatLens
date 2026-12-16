"""Lexical search: exact words, where the embedding only knows similar meaning."""

from __future__ import annotations

import pytest

from threatlens.retrieval.bm25 import BM25Index, tokenize

FILLER = [(f"software:S{i:04d}", "software", f"filler{i} text") for i in range(10)]


def _ids(ranking: list[tuple[str, float]]) -> list[str]:
    return [node_id for node_id, _ in ranking]


# --- tokenizer -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "identifier",
    ["T1190", "T1059.001", "CVE-2019-1942", "CVE-2021-44228", "M1030", "G0016", "S0154", "TA0001"],
)
def test_identifiers_stay_whole(identifier):
    """Split on the dot or the dash, T1059.001 would match every T1059 and a CVE id every
    other CVE of that year."""
    assert tokenize(f"See {identifier}, now.") == ["see", identifier.lower(), "now"]


@pytest.mark.parametrize(
    ("text", "tokens"),
    [
        ("Print Spooler", ["print", "spooler"]),
        ("public-facing app_name", ["public", "facing", "app", "name"]),
        ("Log4j2's lookup.", ["log4j2", "s", "lookup"]),
        ("naïve 攻撃", ["naïve", "攻撃"]),
        ("T10590", ["t10590"]),
        ("T1059.0012", ["t1059", "0012"]),
        ("  ... ", []),
    ],
)
def test_other_text_splits_into_lower_case_words(text, tokens):
    assert tokenize(text) == tokens


# --- ranking -------------------------------------------------------------------------


def test_a_node_with_the_rare_word_ranks_first():
    index = BM25Index(
        [
            ("technique:T0001", "technique", "the print spooler service runs"),
            ("technique:T0002", "technique", "the service runs and the service stops"),
            *FILLER,
        ]
    )
    assert _ids(index.search("spooler service"))[0] == "technique:T0001"


def test_a_node_that_shares_no_word_is_not_ranked():
    """Ranked at zero they would all tie, and the order of their ids would look like a
    result. Fusion would then reward them for it."""
    index = BM25Index([("technique:T0001", "technique", "print spooler"), *FILLER])
    assert _ids(index.search("spooler")) == ["technique:T0001"]
    assert index.search("unrelated words") == []
    assert index.search("...") == []


def test_a_word_in_most_texts_counts_for_nothing():
    """The library's default gives such a word a higher weight than one found in just under
    half of the texts, so a query full of common words would rank by them."""
    chunks = [(f"technique:T{i:04d}", "technique", f"the word{i}") for i in range(10)]
    index = BM25Index([*chunks, ("technique:T9999", "technique", "spooler")])
    assert index.search("the") == []
    assert _ids(index.search("the the the spooler")) == ["technique:T9999"]


def test_a_node_is_ranked_once_by_its_best_chunk():
    index = BM25Index(
        [
            ("technique:T0001", "technique", "spooler and some other words here"),
            ("technique:T0001", "technique", "spooler spooler"),
            ("technique:T0001", "technique", "spooler near the end of a long text"),
            ("technique:T0002", "technique", "spooler again"),
            *FILLER,
        ]
    )
    ranking = index.search("spooler")
    assert _ids(ranking) == ["technique:T0001", "technique:T0002"]
    assert ranking[0][1] > ranking[1][1]


def test_equal_scores_are_ordered_by_id():
    tied = ["technique:T10590", "technique:T1059.001", "technique:T1059"]
    index = BM25Index([*[(node_id, "technique", "spooler") for node_id in tied], *FILLER])
    assert _ids(index.search("spooler")) == sorted(tied)


# --- restricting the search ----------------------------------------------------------

MIXED = [
    ("cve:CVE-2021-34527", "cve", "spooler"),
    ("technique:T0001", "technique", "spooler one"),
    ("mitigation:M0001", "mitigation", "spooler one two"),
    ("technique:T0002", "technique", "spooler one two three"),
    *FILLER,
]


@pytest.mark.parametrize(
    ("restriction", "expected"),
    [
        ({"kind": "technique"}, ["technique:T0001", "technique:T0002"]),
        (
            {"exclude": {"cve:CVE-2021-34527"}},
            ["technique:T0001", "mitigation:M0001", "technique:T0002"],
        ),
        (
            {"within": {"technique:T0002", "mitigation:M0001"}},
            ["mitigation:M0001", "technique:T0002"],
        ),
        (
            {"within": {"technique:T0002", "mitigation:M0001"}, "kind": "technique"},
            ["technique:T0002"],
        ),
        ({"within": set()}, []),
    ],
)
def test_a_restriction_removes_nodes_without_changing_the_rest(restriction, expected):
    """Scores come from the whole collection either way. Counting words only in the part
    being searched would change every score when the part changes."""
    index = BM25Index(MIXED)
    unrestricted = dict(index.search("spooler"))
    ranking = index.search("spooler", **restriction)
    assert _ids(ranking) == expected
    assert all(unrestricted[node_id] == score for node_id, score in ranking)


@pytest.mark.negative
def test_an_index_over_nothing_is_refused():
    """It means nothing has been embedded yet. An empty ranking would read as a bad score."""
    with pytest.raises(ValueError, match="threatlens embed"):
        BM25Index([])
