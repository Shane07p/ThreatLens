"""Structural groundedness: every claim of a generated answer cites a node, and every
citation resolves to the evidence the answer was given. No model involved."""

from __future__ import annotations

import pytest

from threatlens.eval.groundedness import Claim, split_claims, structural_groundedness

EVIDENCE = {"cve:CVE-2021-34527", "technique:T1068", "technique:T1059.001", "mitigation:M1051"}


# --- split_claims --------------------------------------------------------------------


def test_each_sentence_is_a_claim_with_its_own_citations():
    answer = (
        "CVE-2021-34527 lets an attacker gain SYSTEM [^cve:CVE-2021-34527]. "
        "It maps to privilege escalation [^technique:T1068]."
    )
    assert split_claims(answer) == [
        Claim("CVE-2021-34527 lets an attacker gain SYSTEM.", ("cve:CVE-2021-34527",)),
        Claim("It maps to privilege escalation.", ("technique:T1068",)),
    ]


def test_a_citation_after_the_full_stop_belongs_to_the_sentence_before_it():
    """Models put the marker on either side of the full stop. After it, it still cites the
    sentence that just ended, not the next one."""
    answer = "Patch the spooler.[^mitigation:M1051] Then disable it.[^technique:T1068]"
    assert [c.cited for c in split_claims(answer)] == [
        ("mitigation:M1051",),
        ("technique:T1068",),
    ]


def test_a_claim_can_cite_several_nodes():
    answer = "Both apply [^technique:T1068][^mitigation:M1051]."
    assert split_claims(answer)[0].cited == ("technique:T1068", "mitigation:M1051")


def test_an_id_with_a_dot_does_not_end_a_sentence():
    """T1059.001 and CVE ids contain dots and dashes. Splitting there would make two claims
    out of one, the first of them uncited."""
    answer = "It runs PowerShell, sub-technique T1059.001 [^technique:T1059.001]."
    assert len(split_claims(answer)) == 1


@pytest.mark.parametrize("abbreviation", ["e.g.", "i.e.", "etc.", "vs."])
def test_common_abbreviations_do_not_end_a_sentence(abbreviation):
    answer = f"Scripts run, {abbreviation} PowerShell [^technique:T1059.001]."
    assert len(split_claims(answer)) == 1


def test_list_items_are_claims_and_headings_are_not():
    answer = (
        "## Mitigations\n"
        "\n"
        "- Disable the print spooler [^mitigation:M1051].\n"
        "* Restrict driver installation [^mitigation:M1051]\n"
        "1. Apply the patch [^cve:CVE-2021-34527].\n"
    )
    assert split_claims(answer) == [
        Claim("Disable the print spooler.", ("mitigation:M1051",)),
        Claim("Restrict driver installation", ("mitigation:M1051",)),
        Claim("Apply the patch.", ("cve:CVE-2021-34527",)),
    ]


def test_a_line_that_introduces_a_list_is_not_a_claim():
    """'The attacker can:' asserts nothing until the items under it do."""
    answer = "The attacker can:\n- run code as SYSTEM [^technique:T1068]."
    assert [c.text for c in split_claims(answer)] == ["run code as SYSTEM."]


def test_a_marker_on_its_own_line_cites_the_claim_before_it():
    answer = "The flaw is in the spooler.\n[^cve:CVE-2021-34527]"
    assert split_claims(answer) == [
        Claim("The flaw is in the spooler.", ("cve:CVE-2021-34527",)),
    ]


def test_an_uncited_sentence_is_a_claim_with_no_citations():
    answer = "Patch it [^mitigation:M1051]. Attackers love this bug."
    assert split_claims(answer)[1] == Claim("Attackers love this bug.", ())


def test_a_malformed_marker_is_still_read_as_a_citation():
    """`[^T1068]` has no kind, so it resolves to nothing. Ignoring it would hide it."""
    assert split_claims("Escalation [^T1068].")[0].cited == ("T1068",)


def test_an_empty_answer_has_no_claims():
    assert split_claims("") == []
    assert split_claims("  \n## Heading\n\n") == []


# --- structural_groundedness ---------------------------------------------------------


def test_a_fully_grounded_answer_scores_one_on_both():
    answer = (
        "The spooler flaw [^cve:CVE-2021-34527] gives SYSTEM [^technique:T1068]. "
        "Disable the spooler [^mitigation:M1051]."
    )
    result = structural_groundedness(answer, EVIDENCE)
    assert (result.claim_coverage, result.citation_validity) == (1.0, 1.0)
    assert result.uncited == ()
    assert result.unresolved == ()
    assert result.claims == 2


def test_an_uncited_claim_is_named_and_lowers_coverage():
    answer = "Disable the spooler [^mitigation:M1051]. Attackers love this bug."
    result = structural_groundedness(answer, EVIDENCE)
    assert result.claim_coverage == 0.5
    assert result.uncited == ("Attackers love this bug.",)


def test_a_citation_outside_the_evidence_is_named_and_lowers_validity():
    """A real node id the model was not shown is as ungrounded as an invented one."""
    answer = "It uses exploitation [^technique:T1190]. Escalation follows [^technique:T1068]."
    result = structural_groundedness(answer, EVIDENCE)
    assert result.citation_validity == 0.5
    assert result.unresolved == ("technique:T1190",)
    assert result.claim_coverage == 1.0


def test_every_unresolved_marker_counts_repeats_included():
    answer = "One [^technique:T9999]. Two [^technique:T9999]. Three [^technique:T1068]."
    result = structural_groundedness(answer, EVIDENCE)
    assert result.unresolved == ("technique:T9999", "technique:T9999")
    assert result.citation_validity == pytest.approx(1 / 3)


def test_a_citation_outside_any_claim_is_still_checked():
    """A heading is not a claim, but a marker in it is still a citation the reader sees."""
    answer = "## Privilege escalation [^technique:T9999]\n\nEscalation follows [^technique:T1068]."
    result = structural_groundedness(answer, EVIDENCE)
    assert result.unresolved == ("technique:T9999",)
    assert result.citation_validity == 0.5


@pytest.mark.negative
def test_an_answer_with_nothing_to_score_is_not_a_perfect_score():
    """No claims and no citations is N/A, not 1.0. An empty answer must never read as
    perfectly grounded."""
    result = structural_groundedness("", EVIDENCE)
    assert (result.claim_coverage, result.citation_validity) == (None, None)


@pytest.mark.negative
def test_an_answer_with_no_citations_has_no_validity_score():
    result = structural_groundedness("Attackers love this bug.", EVIDENCE)
    assert result.claim_coverage == 0.0
    assert result.citation_validity is None
