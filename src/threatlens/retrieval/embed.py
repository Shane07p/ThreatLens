"""Turn text into vectors with a pluggable encoder.

The encoder is a protocol — tests inject a deterministic stub, production uses
SentenceTransformer. load_encoder() is the only place that touches real weights.
"""

from __future__ import annotations

import hashlib
import re
from typing import Protocol

MODEL_NAME = "BAAI/bge-small-en-v1.5"

# A commit, not a branch: weights updated upstream would change every stored vector and every
# published number. After changing it, re-run `threatlens embed`.
MODEL_REVISION = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"

# The files that decide what the model computes. All of them have to be in the local cache
# before it is trusted, because the library does not always fail when one is missing: without
# modules.json it falls back to mean pooling and returns different vectors with no error.
MODEL_FILES = (
    "modules.json",
    "1_Pooling/config.json",
    "config.json",
    "sentence_bert_config.json",
    "tokenizer.json",
    "model.safetensors",
)

EMBEDDING_DIM = 384


class Encoder(Protocol):
    """Anything that turns a list of strings into a list of float vectors.

    `max_tokens` is how much text it reads, not counting the special tokens it adds itself.
    It ignores the rest without an error. `token_spans` gives the (start, end) position of
    every token in a text, however long, so text can be split to fit.
    """

    @property
    def max_tokens(self) -> int: ...

    def token_spans(self, text: str) -> list[tuple[int, int]]: ...

    def encode(self, texts: list[str]) -> list[list[float]]: ...


def load_encoder() -> Encoder:
    """Load the real SentenceTransformer model (CPU only).

    Expensive — call once and pass the result around. Unit tests never load real weights.

    Always the same pinned revision. Downloads it the first time, and makes no network
    request once the local copy is complete.
    """
    from huggingface_hub import try_to_load_from_cache
    from sentence_transformers import SentenceTransformer

    complete = all(
        isinstance(try_to_load_from_cache(MODEL_NAME, name, revision=MODEL_REVISION), str)
        for name in MODEL_FILES
    )
    model = SentenceTransformer(
        MODEL_NAME, revision=MODEL_REVISION, device="cpu", local_files_only=complete
    )

    tokenizer = model.tokenizer

    class _Wrapper:
        max_tokens = model.max_seq_length - tokenizer.num_special_tokens_to_add()

        def token_spans(self, text: str) -> list[tuple[int, int]]:
            return tokenizer(
                text,
                add_special_tokens=False,
                return_offsets_mapping=True,
                truncation=False,
                verbose=False,
            )["offset_mapping"]

        def encode(self, texts: list[str]) -> list[list[float]]:
            return model.encode(texts, show_progress_bar=False, convert_to_numpy=True).tolist()

    return _Wrapper()


class StubEncoder:
    """Deterministic fake encoder for unit tests.

    Produces a 384-dim vector derived from the SHA-256 of the input. Same input
    always yields the same vector; different inputs yield different vectors. Its tokens
    are whole words.
    """

    max_tokens = 300

    def token_spans(self, text: str) -> list[tuple[int, int]]:
        return [m.span() for m in re.finditer(r"\S+", text)]

    def encode(self, texts: list[str]) -> list[list[float]]:
        return [self._hash_to_vector(t) for t in texts]

    @staticmethod
    def _hash_to_vector(text: str) -> list[float]:
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        raw = list(digest) * (EMBEDDING_DIM // len(digest) + 1)
        vec = [b / 255.0 for b in raw[:EMBEDDING_DIM]]
        return vec
