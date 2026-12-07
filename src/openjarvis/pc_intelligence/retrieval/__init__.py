"""Hybrid retrieval for the PC knowledge graph."""

from __future__ import annotations

from .embeddings import (
    EmbeddingUnavailable,
    HashEmbedder,
    OllamaEmbedder,
    SentenceTransformerEmbedder,
    build_embedder,
)
from .hybrid import HybridHit, HybridResult, HybridSearch
from .pipeline import (
    Evidence,
    PipelineResult,
    RelationshipEvidence,
    RetrievalPipeline,
)
from .query_understanding import QueryHints, normalize_query, understand_query
from .vector_index import (
    VectorIndex,
    VectorIndexError,
    get_index,
    index_chunks,
    rebuild_index,
    search_index,
)

__all__ = [
    "EmbeddingUnavailable",
    "HashEmbedder",
    "OllamaEmbedder",
    "SentenceTransformerEmbedder",
    "build_embedder",
    "HybridHit",
    "HybridResult",
    "HybridSearch",
    "Evidence",
    "PipelineResult",
    "RelationshipEvidence",
    "RetrievalPipeline",
    "QueryHints",
    "normalize_query",
    "understand_query",
    "VectorIndex",
    "VectorIndexError",
    "get_index",
    "index_chunks",
    "rebuild_index",
    "search_index",
]
