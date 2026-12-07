"""FAISS mapping and rebuild tests."""

from __future__ import annotations

import pytest

from openjarvis.pc_intelligence.graph.models import Chunk, Entity
from openjarvis.pc_intelligence.retrieval.embeddings import HashEmbedder
from openjarvis.pc_intelligence.retrieval.vector_index import (
    VectorIndex,
    VectorIndexError,
    index_chunks,
    rebuild_index,
    search_index,
)

faiss = pytest.importorskip("faiss")


def _add(store, entity_id: str, name: str, text: str) -> None:
    store.upsert_entity(Entity(entity_id=entity_id, entity_type="file", name=name))
    store.replace_chunks(
        entity_id,
        [Chunk(entity_id=entity_id, chunk_index=0, text=text)],
    )


def test_index_chunks_and_search(store, tmp_path) -> None:
    _add(store, "a", "auth.ts", "export function login() { authentication }")
    _add(store, "b", "db.ts", "database migration and schema")

    embedder = HashEmbedder(dim=64)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=64)
    stats = index_chunks(store, index, embedder, batch_size=2)

    assert stats["embedded"] == 2
    assert index.size == 2

    hits, stale = search_index(store, index, embedder, "authentication login", k=2)
    assert stale == 0
    assert hits
    assert hits[0][0].entity_id == "a"


def test_index_skips_already_embedded_chunks(store, tmp_path) -> None:
    _add(store, "a", "auth.ts", "authentication")
    embedder = HashEmbedder(dim=64)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=64)

    first = index_chunks(store, index, embedder)
    second = index_chunks(store, index, embedder)
    assert first["embedded"] == 1
    assert second["embedded"] == 0


def test_rebuild_is_equivalent(store, tmp_path) -> None:
    _add(store, "a", "auth.ts", "authentication login")
    _add(store, "b", "db.ts", "database migration")
    embedder = HashEmbedder(dim=64)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=64)
    index_chunks(store, index, embedder)

    before = [
        entity.entity_id
        for entity, _chunk, _score in search_index(
            store, index, embedder, "authentication", k=2
        )[0]
    ]
    stats = rebuild_index(store, index, embedder)
    after = [
        entity.entity_id
        for entity, _chunk, _score in search_index(
            store, index, embedder, "authentication", k=2
        )[0]
    ]
    assert stats["embedded"] == 2
    assert before == after


def test_deleted_entity_is_not_returned(store, tmp_path) -> None:
    _add(store, "a", "auth.ts", "authentication")
    _add(store, "b", "db.ts", "database migration")
    embedder = HashEmbedder(dim=64)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=64)
    index_chunks(store, index, embedder)

    store.delete_entity("a")
    hits, stale = search_index(store, index, embedder, "authentication", k=2)

    assert all(entity.entity_id != "a" for entity, _chunk, _score in hits)
    assert stale >= 1


def test_dimension_mismatch_is_rejected(store, tmp_path) -> None:
    _add(store, "a", "auth.ts", "authentication")
    index = VectorIndex(tmp_path / "vectors.faiss", dim=64)
    index_chunks(store, index, HashEmbedder(dim=64))

    other = HashEmbedder(dim=32)
    with pytest.raises(VectorIndexError):
        index.add(other.embed(["text"]))


def test_index_persists_to_disk(store, tmp_path) -> None:
    _add(store, "a", "auth.ts", "authentication")
    path = tmp_path / "vectors.faiss"
    index = VectorIndex(path, dim=64)
    index_chunks(store, index, HashEmbedder(dim=64))
    index.save()

    reopened = VectorIndex(path)
    assert reopened.size == 1


def test_search_on_empty_index_is_safe(store, tmp_path) -> None:
    index = VectorIndex(tmp_path / "empty.faiss", dim=64)
    hits, stale = search_index(store, index, HashEmbedder(dim=64), "anything")
    assert hits == []
    assert stale == 0
