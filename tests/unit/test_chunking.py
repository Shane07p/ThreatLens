"""Splitting node text into chunks the embedding model can read whole.

The model drops everything past its token limit without an error, so a chunk that is too long
loses its tail: the text is stored but can never be found.
"""

from __future__ import annotations

import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from threatlens.ingest.embed import chunk_text


def words(text: str) -> list[tuple[int, int]]:
    """One token per word, so a limit reads as a number of words."""
    return [m.span() for m in re.finditer(r"\S+", text)]


def pieces(text: str) -> list[tuple[int, int]]:
    """Several tokens per word, like the real tokenizer: the first piece of a word is two
    characters and the rest are four. Text cut inside a word then has more tokens than the
    same text had before the cut, which is what makes counting once not enough."""
    spans = []
    for start, end in words(text):
        spans.append((start, min(start + 2, end)))
        spans += [(i, min(i + 4, end)) for i in range(start + 2, end, 4)]
    return spans


def sentences(*lengths: int) -> str:
    """Sentences of the given lengths in words. Every word is unique: s1w0, s1w1, ..."""
    return " ".join(
        " ".join(f"s{i}w{j}" for j in range(length)) + "." for i, length in enumerate(lengths)
    )


def test_text_within_the_limit_is_one_unchanged_chunk():
    text = "First line.\n\nSecond line, with detail."
    assert chunk_text(text, 10, words) == [text]


@pytest.mark.parametrize("empty", ["", "  \n\n "])
def test_text_with_nothing_in_it_gives_no_chunks(empty):
    assert chunk_text(empty, 10, words) == []


def test_chunks_break_between_sentences():
    """Nothing here needs a sentence cut in half, so none is. Six words are free after the
    second sentence, which is not enough for the third."""
    chunks = chunk_text(sentences(7, 7, 7, 7), 20, words)
    assert all(re.fullmatch(r"s\dw0 .*s\dw6\.", chunk) for chunk in chunks)


def test_neighbouring_chunks_share_a_sentence():
    """A fact that depends on the sentence before it stays findable in one chunk."""
    first, second, third = chunk_text(sentences(5, 5, 5, 5), 10, words)
    assert first.endswith("s1w4.") and second.startswith("s1w0")
    assert second.endswith("s2w4.") and third.startswith("s2w0")


def test_a_shared_sentence_is_dropped_when_it_leaves_no_room_for_new_text():
    """Repeating the nine-word sentence would fill the chunk without adding anything."""
    chunks = chunk_text(sentences(9, 9), 10, words)
    assert [chunk.split()[0] for chunk in chunks] == ["s0w0", "s1w0"]


def test_a_sentence_longer_than_the_limit_is_split_between_words():
    """CVE descriptions are often one run-on sentence. The overlap used to add such a
    sentence a second time: 504 words in, 1,004 out."""
    chunks = chunk_text(sentences(25), 10, words)
    assert [len(chunk.split()) for chunk in chunks] == [10, 10, 5]
    assert " ".join(chunks) == sentences(25)


def test_a_word_is_kept_whole_when_there_is_a_space_to_break_at():
    """With several tokens per word the limit usually falls inside one. Half a word is
    neither searchable nor readable."""
    text = " ".join(f"identifier{i}" for i in range(40))
    chunks = chunk_text(text, 10, pieces)
    assert len(chunks) > 1
    assert [w for chunk in chunks for w in chunk.split()] == text.split()


def test_a_single_word_longer_than_the_limit_is_still_split_to_fit():
    """A long URL or an encoded payload has no space to break at. The pieces after a cut
    count as more tokens than before it, so each chunk has to be counted again."""
    word = "".join(chr(ord("a") + i % 26) for i in range(100))
    chunks = chunk_text(word, 5, pieces)
    assert len(chunks) > 1
    assert all(len(pieces(chunk)) <= 5 for chunk in chunks)
    assert "".join(chunks) == word


@pytest.mark.negative
def test_a_limit_with_no_room_for_text_is_refused():
    with pytest.raises(ValueError, match="no room"):
        chunk_text("some text", 0, words)


@given(
    lengths=st.lists(st.integers(min_value=1, max_value=30), min_size=1, max_size=12),
    limit=st.integers(min_value=3, max_value=40),
    tokens=st.sampled_from([words, pieces]),
)
def test_every_chunk_fits_and_no_text_is_lost(lengths, limit, tokens):
    text = sentences(*lengths)
    chunks = chunk_text(text, limit, tokens)

    assert all(len(tokens(chunk)) <= limit for chunk in chunks)

    # Each chunk starts no later than where the one before it stopped, so the chunks cover
    # the text from end to end with no gap.
    covered = 0
    for chunk in chunks:
        start = text.rfind(chunk, 0, covered + len(chunk) + 1)
        assert start != -1
        assert text[covered:start].strip() == ""
        assert start + len(chunk) > covered
        covered = start + len(chunk)
    assert covered == len(text)
