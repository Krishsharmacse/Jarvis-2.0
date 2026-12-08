"""Pluggable, lazily loaded text embedders.

The default is deliberately boring: an Ollama HTTP embedder when the local
server and model are available, otherwise sentence-transformers if it imports,
otherwise a deterministic hashing embedder. The hashing embedder is a
*fallback*, not a semantic model: it only captures token overlap. It exists so
hybrid retrieval and its tests work on machines where the ML stack is broken.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


class EmbeddingUnavailable(RuntimeError):
    """No configured embedding backend could be loaded."""


def normalize_vector(vector: Sequence[float]) -> List[float]:
    norm = math.sqrt(sum(value * value for value in vector))
    if norm <= 0:
        return [0.0 for _ in vector]
    return [float(value) / norm for value in vector]


class HashEmbedder:
    """Deterministic hashed bag-of-words embedding (fallback only)."""

    model_name = "hash-token-v1"
    model_version = "1"

    def __init__(self, dim: int = 384) -> None:
        if dim < 8:
            raise ValueError("dim must be >= 8")
        self.dim = dim

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        return [self._embed_one(text) for text in texts]

    def _embed_one(self, text: str) -> List[float]:
        vector = [0.0] * self.dim
        for token in _TOKEN_RE.findall((text or "").lower()):
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            bucket = int.from_bytes(digest[:4], "little") % self.dim
            sign = 1.0 if digest[4] & 1 else -1.0
            vector[bucket] += sign
        return normalize_vector(vector)


class OllamaEmbedder:
    """Calls a local Ollama server; no Python ML dependencies."""

    model_version = "1"

    def __init__(
        self,
        model: str = "nomic-embed-text",
        *,
        url: str = "http://127.0.0.1:11434",
        timeout: float = 30.0,
    ) -> None:
        self.model_name = model
        self._url = url.rstrip("/")
        self._timeout = timeout
        self.dim = 0

    def _request(self, path: str, payload: Optional[dict] = None) -> dict:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"{self._url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="GET" if data is None else "POST",
        )
        with urllib.request.urlopen(request, timeout=self._timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    def probe(self) -> bool:
        try:
            tags = self._request("/api/tags")
        except (urllib.error.URLError, OSError, ValueError):
            return False
        names = {item.get("name", "") for item in tags.get("models", [])}
        base = self.model_name.split(":")[0]
        return any(
            name == self.model_name or name.startswith(base + ":")
            for name in names
        )

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        if not texts:
            return []

        try:
            payload = self._request(
                "/api/embed",
                {"model": self.model_name, "input": list(texts)},
            )
        except urllib.error.HTTPError as exc:
            if exc.code not in (404, 405):
                raise EmbeddingUnavailable(
                    f"Ollama embedding failed: {exc}"
                ) from exc
            return self._embed_legacy(texts)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise EmbeddingUnavailable(
                f"Ollama embedding failed: {exc}"
            ) from exc

        vectors = payload.get("embeddings")
        if not isinstance(vectors, list) or len(vectors) != len(texts):
            raise EmbeddingUnavailable(
                "Ollama returned an unexpected number of embeddings"
            )
        return self._normalise_vectors(vectors)

    def _embed_legacy(self, texts: Sequence[str]) -> List[List[float]]:
        """Use the older single-input endpoint when batch embedding is unsupported."""
        vectors = []
        for text in texts:
            try:
                payload = self._request(
                    "/api/embeddings", {"model": self.model_name, "prompt": text}
                )
            except (urllib.error.URLError, OSError, ValueError) as exc:
                raise EmbeddingUnavailable(
                    f"Ollama embedding failed: {exc}"
                ) from exc
            vector = payload.get("embedding")
            if not vector:
                raise EmbeddingUnavailable("Ollama returned no embedding")
            vectors.append(vector)
        return self._normalise_vectors(vectors)

    def _normalise_vectors(
        self, vectors: Sequence[Sequence[float]]
    ) -> List[List[float]]:
        dimensions = {len(vector) for vector in vectors if vector}
        if len(dimensions) != 1 or any(not vector for vector in vectors):
            raise EmbeddingUnavailable("Ollama returned invalid embedding dimensions")
        dimension = dimensions.pop()
        if self.dim and self.dim != dimension:
            raise EmbeddingUnavailable(
                f"Ollama embedding dimension {dimension} != expected {self.dim}"
            )
        self.dim = dimension
        return [normalize_vector(vector) for vector in vectors]


class SentenceTransformerEmbedder:
    """Wraps sentence-transformers, importing torch only on first use."""

    model_version = "1"

    def __init__(self, model: str = "all-MiniLM-L6-v2") -> None:
        self.model_name = model
        self._model = None
        self.dim = 0

    def _load(self):
        if self._model is not None:
            return self._model
        try:
            from sentence_transformers import SentenceTransformer
        except Exception as exc:  # noqa: BLE001 - dependency conflict is common
            raise EmbeddingUnavailable(
                f"sentence-transformers unavailable: {exc}"
            ) from exc
        try:
            self._model = SentenceTransformer(self.model_name, device="cpu")
        except Exception as exc:  # noqa: BLE001
            raise EmbeddingUnavailable(
                f"could not load {self.model_name}: {exc}"
            ) from exc
        self.dim = int(self._model.get_sentence_embedding_dimension() or 0)
        return self._model

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        model = self._load()
        vectors = model.encode(
            list(texts),
            batch_size=32,
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        return [normalize_vector(list(map(float, vector))) for vector in vectors]


@dataclass(frozen=True)
class EmbedderChoice:
    embedder: object
    backend: str
    warnings: Tuple[str, ...] = ()


def build_embedder(config, *, allow_hash_fallback: bool = True) -> EmbedderChoice:
    """Build the configured embedder without importing heavy ML packages early."""
    backend = (getattr(config, "embedding_backend", "auto") or "auto").lower()
    warnings: List[str] = []

    def _hash() -> EmbedderChoice:
        if not allow_hash_fallback:
            raise EmbeddingUnavailable(
                "no embedding backend available and hash fallback is disabled"
            )
        warnings.append("using deterministic hash embeddings (no semantic model)")
        return EmbedderChoice(
            HashEmbedder(dim=max(8, int(config.embedding_dim))),
            "hash",
            tuple(warnings),
        )

    if backend == "hash":
        return EmbedderChoice(
            HashEmbedder(dim=max(8, int(config.embedding_dim))), "hash"
        )

    if backend in ("auto", "ollama"):
        ollama = OllamaEmbedder(
            getattr(config, "ollama_model", "nomic-embed-text"),
            url=getattr(config, "ollama_url", "http://127.0.0.1:11434"),
        )
        if backend == "ollama":
            if not ollama.probe():
                raise EmbeddingUnavailable("Ollama model is not available")
            return EmbedderChoice(ollama, "ollama")
        if ollama.probe():
            return EmbedderChoice(ollama, "ollama")
        warnings.append("Ollama embedding model not available")

    if backend in ("auto", "sentence-transformers"):
        try:
            embedder = SentenceTransformerEmbedder(config.embedding_model)
            embedder.embed(["warmup"])
            return EmbedderChoice(embedder, "sentence-transformers", tuple(warnings))
        except EmbeddingUnavailable as exc:
            if backend == "sentence-transformers":
                raise
            warnings.append(str(exc))

    if backend not in ("auto", "ollama", "sentence-transformers", "hash"):
        warnings.append(f"unknown embedding backend {backend!r}")
    return _hash()


__all__ = [
    "EmbeddingUnavailable",
    "EmbedderChoice",
    "HashEmbedder",
    "OllamaEmbedder",
    "SentenceTransformerEmbedder",
    "build_embedder",
    "normalize_vector",
]
