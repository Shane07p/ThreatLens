"""Structural groundedness of a generated answer: no model, no cost, expected score 1.0.

Two questions, both answered from the text alone:

- Does every claim carry a citation? (`claim_coverage`)
- Does every citation resolve to a node the answer was given as evidence? (`citation_validity`)

Whether a cited node actually supports its claim is a different, harder question for an LLM
judge, and is not asked here.

The answer is checked as the model wrote it, before any rendering. A citation is a footnote
marker holding a node id, `[^technique:T1190]`. A claim is a sentence, or a list item without
a full stop. Headings, blank lines, and a line that ends in a colon to introduce a list are
not claims. A marker cites the sentence it sits in, or the one just before it when it follows
the full stop or stands on a line of its own.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterator
from dataclasses import dataclass

from threatlens.eval.metrics import citation_validity, claim_coverage

# Anything inside the brackets counts, so a malformed id such as `[^T1068]` is caught as
# unresolved instead of being ignored.
_MARKER = re.compile(r"\[\^([^\]\s]+)\]")

# A sentence ends at . ! or ? followed by whitespace or the end of the line, with any markers
# right after it. The dots inside T1059.001 or a version number are followed by a digit.
_END = re.compile(r"[.!?](?:\s*\[\^[^\]\s]+\])*(?=\s|$)")

_ABBREVIATION = re.compile(r"(?:^|\s)(?:e\.g|i\.e|etc|vs|cf)$", re.IGNORECASE)
_HEADING = re.compile(r"^\s*#")
_BULLET = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
_SPACE_BEFORE_PUNCTUATION = re.compile(r"\s+([.!?,;:])")


@dataclass(frozen=True)
class Claim:
    """One claim, its text without the markers, and the node ids it cites in order."""

    text: str
    cited: tuple[str, ...]


@dataclass(frozen=True)
class StructuralGroundedness:
    """The two scores, and what lowered them. `uncited` lists the claims with no citation;
    `unresolved` lists every citation not in the evidence, repeats included.

    A score is None when there is nothing to score: no claims, or no citations. An empty
    answer must never read as perfectly grounded.
    """

    claims: int
    claim_coverage: float | None
    citation_validity: float | None
    uncited: tuple[str, ...]
    unresolved: tuple[str, ...]


def split_claims(answer: str) -> list[Claim]:
    """The claims of an answer, in order, each with the node ids it cites."""
    claims: list[Claim] = []
    for line in answer.splitlines():
        if not line.strip() or _HEADING.match(line):
            continue
        for sentence in _sentences(_BULLET.sub("", line)):
            cited = tuple(_MARKER.findall(sentence))
            text = _SPACE_BEFORE_PUNCTUATION.sub(r"\1", " ".join(_MARKER.sub("", sentence).split()))
            if not re.search(r"\w", text):
                if claims and cited:
                    last = claims[-1]
                    claims[-1] = Claim(last.text, last.cited + cited)
                continue
            if text.endswith(":"):
                continue
            claims.append(Claim(text, cited))
    return claims


def structural_groundedness(answer: str, evidence_ids: Collection[str]) -> StructuralGroundedness:
    """Check an answer against the ids of the evidence it was given.

    Every marker in the answer counts towards validity, wherever it stands, so a citation
    in a heading cannot escape the check.
    """
    claims = split_claims(answer)
    cited = _MARKER.findall(answer)
    evidence = set(evidence_ids)
    return StructuralGroundedness(
        claims=len(claims),
        claim_coverage=claim_coverage([claim.cited for claim in claims]),
        citation_validity=citation_validity(cited, evidence),
        uncited=tuple(claim.text for claim in claims if not claim.cited),
        unresolved=tuple(node_id for node_id in cited if node_id not in evidence),
    )


def _sentences(line: str) -> Iterator[str]:
    """Split one line at the ends of its sentences, keeping markers that follow a full stop
    with the sentence before it."""
    start = 0
    for end in _END.finditer(line):
        if _ABBREVIATION.search(line, start, end.start()):
            continue
        yield line[start : end.end()]
        start = end.end()
    if line[start:].strip():
        yield line[start:]
