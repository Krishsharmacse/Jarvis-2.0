"""Embedding fallback tests (no model download, no network)."""

from __future__ import annotations

import math
import urllib.error

import pytest

from openjarvis.pc_intelligence.config import RetrievalConfig
from openjarvis.pc_intelligence.retrieval.embeddings import (
    EmbeddingUnavailable,
    HashEmbedder,
    OllamaEmbedder,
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


def test_ollama_embeds_batch_with_one_request(monkeypatch) -> None:
    embedder = OllamaEmbedder()
    requests = []

    def request(path, payload):
        requests.append((path, payload))
        return {"embeddings": [[3.0, 4.0], [0.0, 2.0]]}

    monkeypatch.setattr(embedder, "_request", request)

    vectors = embedder.embed(["first", "second"])

    assert len(requests) == 1
    assert requests[0][0] == "/api/embed"
    assert requests[0][1]["input"] == ["first", "second"]
    assert vectors == [[0.6, 0.8], [0.0, 1.0]]
    assert embedder.dim == 2


def test_ollama_falls_back_to_legacy_endpoint_for_old_server(monkeypatch) -> None:
    embedder = OllamaEmbedder()
    requests = []

    def request(path, payload):
        requests.append((path, payload))
        if path == "/api/embed":
            raise urllib.error.HTTPError(
                "http://localhost/api/embed", 404, "not found", {}, None
            )
        return {"embedding": [1.0, 0.0]}

    monkeypatch.setattr(embedder, "_request", request)

    vectors = embedder.embed(["first", "second"])

    assert len(requests) == 3
    assert [path for path, _payload in requests] == [
        "/api/embed",
        "/api/embeddings",
        "/api/embeddings",
    ]
    assert vectors == [[1.0, 0.0], [1.0, 0.0]]
