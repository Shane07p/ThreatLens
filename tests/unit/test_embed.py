"""Tests for retrieval/embed.py — the encoder protocol, its stub, and loading the real one.

Every test uses StubEncoder — a deterministic fake that derives a 384-dim vector
from the SHA-256 of the input string. Real weights are never loaded in this file.
"""

from __future__ import annotations

import re
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from threatlens.retrieval.embed import (
    EMBEDDING_DIM,
    MODEL_FILES,
    MODEL_NAME,
    MODEL_REVISION,
    StubEncoder,
    load_encoder,
)

# ── StubEncoder ─────────────────────────────────────────────────────────────


class TestStubEncoder:
    """The stub produces deterministic vectors of the correct dimension."""

    def test_correct_dimension(self):
        enc = StubEncoder()
        vecs = enc.encode(["hello world"])
        assert len(vecs) == 1
        assert len(vecs[0]) == EMBEDDING_DIM

    def test_deterministic(self):
        enc = StubEncoder()
        v1 = enc.encode(["test input"])[0]
        v2 = enc.encode(["test input"])[0]
        assert v1 == v2

    def test_different_inputs_different_vectors(self):
        enc = StubEncoder()
        v1 = enc.encode(["input A"])[0]
        v2 = enc.encode(["input B"])[0]
        assert v1 != v2

    def test_batch_encoding(self):
        enc = StubEncoder()
        vecs = enc.encode(["a", "b", "c"])
        assert len(vecs) == 3
        assert all(len(v) == EMBEDDING_DIM for v in vecs)

    def test_values_normalized(self):
        enc = StubEncoder()
        vec = enc.encode(["normalize check"])[0]
        assert all(0.0 <= v <= 1.0 for v in vec)


# ── load_encoder ────────────────────────────────────────────────────────────


def _load_with_cached_files(monkeypatch, cached: set[str]) -> dict:
    """Run load_encoder against a fake model library and a fake local cache. Returns the
    arguments the model was loaded with."""
    loaded: dict = {}

    def fake_model(name: str, **kwargs: object) -> MagicMock:
        loaded.update(kwargs, name=name)
        return MagicMock()

    monkeypatch.setitem(
        sys.modules, "sentence_transformers", SimpleNamespace(SentenceTransformer=fake_model)
    )
    monkeypatch.setattr(
        "huggingface_hub.try_to_load_from_cache",
        lambda repo, filename, revision: (
            f"/cache/{filename}"
            if (repo, revision) == (MODEL_NAME, MODEL_REVISION) and filename in cached
            else None
        ),
    )
    load_encoder()
    return loaded


class TestLoadEncoder:
    """The same weights every time, and no network once they are downloaded."""

    def test_the_model_is_pinned_to_a_commit(self, monkeypatch):
        """A branch name moves. Only a full commit hash always means the same weights."""
        assert re.fullmatch(r"[0-9a-f]{40}", MODEL_REVISION)
        loaded = _load_with_cached_files(monkeypatch, set(MODEL_FILES))
        assert (loaded["name"], loaded["revision"]) == (MODEL_NAME, MODEL_REVISION)

    def test_a_complete_local_copy_is_loaded_without_the_network(self, monkeypatch):
        assert _load_with_cached_files(monkeypatch, set(MODEL_FILES))["local_files_only"] is True

    @pytest.mark.parametrize("missing", sorted(MODEL_FILES))
    def test_an_incomplete_local_copy_is_not_trusted(self, monkeypatch, missing):
        """Without modules.json the library falls back to another pooling method and returns
        different vectors with no error, so an interrupted download must be completed."""
        loaded = _load_with_cached_files(monkeypatch, set(MODEL_FILES) - {missing})
        assert loaded["local_files_only"] is False

    def test_modules_json_is_one_of_the_files_checked(self):
        assert "modules.json" in MODEL_FILES


# ── Architecture ────────────────────────────────────────────────────────────


class TestNoLangchainImport:
    """retrieval/ must not import LangChain."""

    def test_no_langchain_in_retrieval(self):
        import importlib
        import sys

        # Ensure the module is loaded
        importlib.import_module("threatlens.retrieval.embed")

        langchain_modules = [name for name in sys.modules if "langchain" in name.lower()]
        assert langchain_modules == [], (
            f"retrieval/ imported LangChain modules: {langchain_modules}"
        )
