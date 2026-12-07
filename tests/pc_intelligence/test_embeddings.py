"""Embedding fallback tests (no model download, no network)."""

from __future__ import annotations

import math

import pytest

from openjarvis.pc_intelligence.config import RetrievalConfig
from openjarvis.pc_intelligence.retrieval.embeddings import (
    EmbeddingUnavailable,
    HashEmbedder,
    build_embedder,
)


def test_hash_embedder_is_deterministic() -> None:
    embedder = HashEmbedder(dim=64)
    first = embedder.embed(["authentication login"])[0]
    second = embedder.embed(["authentication login"])[0]
    assert first == second
    assert len(first) == 64


def test_hash_embedder_is_normalised() -> None:
    vector = HashEmbedder(dim=64).embed(["alpha beta gamma"])[0]
    norm = math.sqrt(sum(value * value for value in vector))
    assert abs(norm - 1.0) < 1e-6


def test_hash_embedder_separates_different_text() -> None:
    embedder = HashEmbedder(dim=128)
    a, b = embedder.embed(["authentication login", "database migration"])
    dot = sum(x * y for x, y in zip(a, b))
    assert dot < 0.9


def test_hash_embedder_handles_empty_text() -> None:
    vector = HashEmbedder(dim=32).embed([""])[0]
    assert vector == [0.0] * 32


def test_hash_embedder_rejects_tiny_dimension() -> None:
    with pytest.raises(ValueError):
        HashEmbedder(dim=4)


def test_build_embedder_explicit_hash() -> None:
    config = RetrievalConfig(embedding_backend="hash", embedding_dim=96)
    choice = build_embedder(config)
    assert choice.backend == "hash"
    assert choice.embedder.dim == 96


def test_build_embedder_no_fallback_raises(monkeypatch) -> None:
    config = RetrievalConfig(embedding_backend="sentence-transformers")

    def fail(self, texts):
        raise EmbeddingUnavailable("missing dependency")

    monkeypatch.setattr(
        "openjarvis.pc_intelligence.retrieval.embeddings."
        "SentenceTransformerEmbedder.embed",
        fail,
    )
    with pytest.raises(EmbeddingUnavailable):
        build_embedder(config)
