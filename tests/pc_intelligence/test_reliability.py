"""Reliability tests: reopen, integrity, stale vectors and rebuilds."""

from __future__ import annotations

import pytest

from openjarvis.pc_intelligence.graph.models import Chunk
from tests.pc_intelligence.helpers import add_entity

faiss = pytest.importorskip("faiss")


def test_graph_reopen_preserves_data(tmp_path) -> None:
    from openjarvis.pc_intelligence.graph import GraphStore

    path = tmp_path / "graph.db"
    first = GraphStore(path)
    try:
        add_entity(first, "f", name="kept.py")
        first.replace_chunks(
            "f", [Chunk(entity_id="f", chunk_index=0, text="kept token")]
        )
    finally:
        first.close()

    second = GraphStore(path)
    try:
        assert second.get_entity("f") is not None
        assert second.search_fts("kept")
    finally:
        second.close()


def test_integrity_check_is_ok(store) -> None:
    add_entity(store, "f", name="a.py")
    store.replace_chunks(
        "f", [Chunk(entity_id="f", chunk_index=0, text="alpha")]
    )
    report = store.integrity_check()
    assert report["integrity"] == "ok"
    assert report["foreign_keys"] == []
    assert report["ok"] is True


def test_bad_fts_query_is_contained(store) -> None:
    from openjarvis.pc_intelligence.tools.graph_bridge import search_content

    add_entity(store, "f", name="a.py")
    store.replace_chunks(
        "f", [Chunk(entity_id="f", chunk_index=0, text="alpha")]
    )
    # Unbalanced quotes are invalid FTS5 syntax; the helper must swallow it.
    assert search_content(store, '"unbalanced', limit=5) == []


def test_stale_vector_rows_are_skipped(store, tmp_path) -> None:
    from openjarvis.pc_intelligence.retrieval.embeddings import HashEmbedder
    from openjarvis.pc_intelligence.retrieval.vector_index import (
        VectorIndex,
        index_chunks,
        search_index,
    )

    add_entity(store, "f", name="gone.py")
    store.replace_chunks(
        "f", [Chunk(entity_id="f", chunk_index=0, text="stale vector token")]
    )
    embedder = HashEmbedder(dim=32)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=32)
    index_chunks(store, index, embedder, batch_size=8)

    store.delete_entity("f", cascade=True)

    hits, stale = search_index(store, index, embedder, "stale vector token")
    assert hits == []
    assert stale >= 1


def test_rebuild_drops_deleted_chunks(store, tmp_path) -> None:
    from openjarvis.pc_intelligence.retrieval.embeddings import HashEmbedder
    from openjarvis.pc_intelligence.retrieval.vector_index import (
        VectorIndex,
        index_chunks,
        rebuild_index,
        search_index,
    )

    for entity_id, text in (
        ("keep", "surviving token"),
        ("drop", "deleted token"),
    ):
        add_entity(store, entity_id, name=f"{entity_id}.py")
        store.replace_chunks(
            entity_id,
            [Chunk(entity_id=entity_id, chunk_index=0, text=text)],
        )

    embedder = HashEmbedder(dim=32)
    index = VectorIndex(tmp_path / "vectors.faiss", dim=32)
    index_chunks(store, index, embedder, batch_size=8)
    store.delete_entity("drop", cascade=True)

    stats = rebuild_index(store, index, embedder, batch_size=8)
    assert stats["chunks"] == 1
    assert stats["index_size"] == 1

    hits, stale = search_index(store, index, embedder, "surviving token")
    assert hits
    assert stale == 0
