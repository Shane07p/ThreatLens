"""Properties of the structural groundedness check over arbitrary answers.

The answer is model output, so its shape is not ours to choose: stray brackets, half
markers, odd punctuation, no punctuation at all. Whatever it is, the check must finish, keep
its scores in range, and never lose or invent a citation.
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from threatlens.eval.groundedness import _MARKER, split_claims, structural_groundedness

node_ids = st.sampled_from(["technique:T1068", "technique:T1059.001", "cve:CVE-2021-34527"])
markers = node_ids.map(lambda node_id: f"[^{node_id}]")

# Free text biased towards the characters the splitter reacts to.
fragments = st.one_of(
    st.text(alphabet=st.sampled_from("ab .!?:-*#[]^\n\t1"), max_size=12),
    markers,
    st.sampled_from(["e.g.", "T1059.001", "- ", "## ", ".", "[^", "]"]),
)
answers = st.lists(fragments, max_size=12).map("".join)

words = st.text(alphabet="abdefghijk", min_size=1, max_size=8)
sentences = st.lists(words, min_size=1, max_size=5).map(" ".join)


@given(answers)
def test_any_answer_is_checked_without_error_and_scores_stay_in_range(answer):
    result = structural_groundedness(answer, {"technique:T1068"})
    for score in (result.claim_coverage, result.citation_validity):
        assert score is None or 0.0 <= score <= 1.0
    assert result.claims == len(split_claims(answer))


@given(answers)
def test_claims_never_cite_more_than_the_answer_does_and_keep_no_markers(answer):
    claims = split_claims(answer)
    cited = [node_id for claim in claims for node_id in claim.cited]
    in_answer = _MARKER.findall(answer)
    for node_id in set(cited):
        assert cited.count(node_id) <= in_answer.count(node_id)
    assert not any(_MARKER.search(claim.text) for claim in claims)


@given(st.lists(st.tuples(sentences, node_ids, st.booleans()), min_size=1, max_size=6))
def test_an_answer_that_cites_every_sentence_is_fully_grounded(parts):
    """Each sentence cites one evidence node, the marker before or after its full stop."""
    answer = " ".join(
        f"{text}.[^{node_id}]" if after else f"{text} [^{node_id}]."
        for text, node_id, after in parts
    )
    result = structural_groundedness(answer, {node_id for _, node_id, _ in parts})
    assert result.claims == len(parts)
    assert (result.claim_coverage, result.citation_validity) == (1.0, 1.0)
    assert [claim.cited for claim in split_claims(answer)] == [(n,) for _, n, _ in parts]
