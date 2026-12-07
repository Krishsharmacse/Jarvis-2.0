"""Hybrid retrieval ranking tests."""

from __future__ import annotations

import time

import pytest

from openjarvis.pc_intelligence.config import RetrievalConfig
from openjarvis.pc_intelligence.graph.models import (
    Chunk,
    Entity,
    FileMetadata,
    Relationship,
)
from openjarvis.pc_intelligence.retrieval.embeddings import HashEmbedder
from openjarvis.pc_intelligence.retrieval.hybrid import HybridSearch
from openjarvis.pc_intelligence.retrieval.vector_index import (
    VectorIndex,
    index_chunks,
)

faiss = pytest.importorskip("faiss")


def _file(store, entity_id: str, name: str, text: str, *, modified=None) -> None:
    store.upsert_entity(Entity(entity_id=entity_id, entity_type="file", name=name))
    store.replace_chunks(
        entity_id,
        [Chunk(entity_id=entity_id, chunk_index=0, text=text)],
    )
    if modified is not None:
        store.set_file_metadata(
            FileMetadata(entity_id=entity_id, modified_at=modified)
        )


def test_fts_only_search(store) -> None:
    _file(store, "a", "auth.ts", "authentication login handler")
    _file(store, "b", "db.ts", "database migration")

    result = HybridSearch(store).search("authentication")
    assert [hit.entity_id for hit in result.hits] == ["a"]
    assert "fts" in result.methods
    assert result.hits[0].snippet


def test_empty_query_returns_nothing(store) -> None:
    result = HybridSearch(store).search("   ")
    assert result.hits == []


def test_hybrid_merges_fts_and_semantic(store, tmp_path) -> None:
    _file(store, "a", "auth.ts", "authentication login handler")
    _file(store, "b", "db.ts", "database migration schema")

    embedder = HashEmbedder(dim=64)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=64)
    index_chunks(store, index, embedder)

    result = HybridSearch(
        store, embedder=embedder, index=index
    ).search("authentication login")
    ids = [hit.entity_id for hit in result.hits]
    assert "a" in ids
    assert "semantic" in result.methods
    assert "fts" in result.methods


def test_graph_neighbours_are_boosted(store) -> None:
    _file(store, "a", "auth.ts", "authentication login handler")
    _file(store, "b", "server.ts", "authentication server bootstrap")
    store.upsert_relationship(
        Relationship(
            source_id="b",
            target_id="a",
            relation_type="IMPORTS",
        )
    )

    result = HybridSearch(store).search("authentication", expand_graph=True)
    by_id = {hit.entity_id: hit for hit in result.hits}
    assert "graph" in result.methods
    assert "graph" in by_id["b"].methods


def test_freshness_breaks_ties(store) -> None:
    now = time.time()
    _file(store, "old", "old.ts", "authentication handler", modified=now - 86_400 * 300)
    _file(store, "new", "new.ts", "authentication handler", modified=now)

    result = HybridSearch(
        store, config=RetrievalConfig(freshness_weight=1.0)
    ).search("authentication")
    assert result.hits[0].entity_id == "new"


def test_limit_marks_truncated(store) -> None:
    _file(store, "a", "auth.ts", "authentication one")
    _file(store, "b", "auth2.ts", "authentication two")

    result = HybridSearch(store).search("authentication", limit=1)
    assert len(result.hits) == 1
    assert result.truncated is True


def test_semantic_failure_degrades_to_fts(store, tmp_path, monkeypatch) -> None:
    _file(store, "a", "auth.ts", "authentication handler")
    embedder = HashEmbedder(dim=64)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=64)
    index_chunks(store, index, embedder)

    def boom(*args, **kwargs):
        raise RuntimeError("index unavailable")

    monkeypatch.setattr(
        "openjarvis.pc_intelligence.retrieval.hybrid.search_index", boom
    )
    result = HybridSearch(store, embedder=embedder, index=index).search(
        "authentication"
    )
    assert [hit.entity_id for hit in result.hits] == ["a"]
    assert "semantic" not in result.methods
