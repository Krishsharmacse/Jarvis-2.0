"""Entity, relationship, metadata, and lifecycle tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from openjarvis.pc_intelligence.graph import GraphConflictError, identity
from openjarvis.pc_intelligence.graph.models import (
    Chunk,
    Entity,
    FileMetadata,
)
from tests.pc_intelligence.helpers import add_edge, add_entity


def test_upsert_and_get_entity(store) -> None:
    entity = add_entity(store, "f1", entity_type="file", name="auth.ts")
    loaded = store.get_entity("f1")
    assert loaded is not None
    assert loaded.entity_id == entity.entity_id
    assert loaded.name == "auth.ts"
    assert loaded.entity_type == "file"


def test_upsert_preserves_created_at(store) -> None:
    first = Entity(
        entity_id="f1",
        entity_type="file",
        name="a",
        created_at=100.0,
        updated_at=100.0,
    )
    store.upsert_entity(first)

    second = Entity(entity_id="f1", entity_type="file", name="b")
    store.upsert_entity(second)

    loaded = store.get_entity("f1")
    assert loaded is not None
    assert loaded.name == "b"
    assert loaded.created_at == pytest.approx(100.0)


def test_duplicate_canonical_path_is_rejected(store, tmp_path: Path) -> None:
    add_entity(store, "a", path=tmp_path / "same.txt")
    with pytest.raises(GraphConflictError):
        add_entity(store, "b", path=tmp_path / "same.txt")


def test_get_entity_by_path(store, tmp_path: Path) -> None:
    path = tmp_path / "Docs" / "readme.md"
    add_entity(store, "doc1", path=path, name="readme.md")
    found = store.get_entity_by_path(path)
    assert found is not None
    assert found.entity_id == "doc1"
    assert found.canonical_path == identity.canonical_path(path)


def test_find_entities_filters(store, tmp_path: Path) -> None:
    add_entity(store, "a", name="alpha.py", path=tmp_path / "src" / "alpha.py")
    add_entity(store, "b", name="beta.py", path=tmp_path / "src" / "beta.py")
    add_entity(store, "c", entity_type="project", name="alpha-project")

    by_name = store.find_entities(name_contains="alpha")
    assert {e.entity_id for e in by_name} == {"a", "c"}

    by_type = store.find_entities(entity_type="project")
    assert {e.entity_id for e in by_type} == {"c"}

    by_prefix = store.find_entities(path_prefix=tmp_path / "src")
    assert {e.entity_id for e in by_prefix} == {"a", "b"}


def test_relationship_upsert_is_idempotent(store) -> None:
    add_entity(store, "a")
    add_entity(store, "b")
    add_edge(store, "a", "b", "IMPORTS", weight=1.0, confidence=0.7)
    add_edge(store, "a", "b", "IMPORTS", weight=2.0, confidence=0.9)

    stats = store.get_graph_statistics()
    assert stats["relations_total"] == 1

    rel = store.get_relationship("a", "b", "imports")
    assert rel is not None
    assert rel.weight == pytest.approx(2.0)
    assert rel.confidence == pytest.approx(0.9)


def test_delete_cascades_children_and_edges(store) -> None:
    add_entity(store, "a", name="a.ts")
    add_entity(store, "b", name="b.ts")
    add_edge(store, "a", "b", "IMPORTS")

    store.set_file_metadata(FileMetadata(entity_id="a", size_bytes=10))
    store.replace_chunks("a", [Chunk(entity_id="a", chunk_index=0, text="needle here")])
    chunk = store.get_chunks("a")[0]
    store.set_embedding(
        "a", chunk_id=chunk.id, vector_id=0, model="test-model", dim=8
    )

    assert store.search_fts("needle")

    assert store.delete_entity("a", cascade=True) is True

    assert store.get_entity("a") is None
    assert store.get_relationship("a", "b", "IMPORTS") is None
    assert store.get_chunks("a") == []
    assert store.get_file_metadata("a") is None
    assert store.search_fts("needle") == []


def test_delete_without_cascade_refuses_children(store) -> None:
    add_entity(store, "p", entity_type="directory", name="parent")
    add_entity(store, "c", parent_id="p")

    with pytest.raises(GraphConflictError):
        store.delete_entity("p", cascade=False)


def test_delete_subtree(store) -> None:
    add_entity(store, "p", entity_type="directory")
    add_entity(store, "c1", parent_id="p")
    add_entity(store, "c2", parent_id="c1")
    add_entity(store, "other")

    removed = store.delete_subtree("p")
    assert removed == 3
    assert store.get_entity("p") is None
    assert store.get_entity("c2") is None
    assert store.get_entity("other") is not None


def test_rename_updates_paths_and_keeps_ids(store, tmp_path: Path) -> None:
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    add_entity(store, "dir", entity_type="directory", path=old_dir)
    add_entity(store, "child", path=old_dir / "f.txt", parent_id="dir")

    renamed = store.rename_entity("dir", new_dir)

    assert renamed.entity_id == "dir"
    assert renamed.canonical_path == identity.canonical_path(new_dir)
    assert renamed.display_path == identity.display_path(new_dir)

    child = store.get_entity("child")
    assert child is not None
    assert child.canonical_path == identity.canonical_path(new_dir / "f.txt")
    assert child.display_path == identity.display_path(new_dir / "f.txt")


def test_file_metadata_roundtrip(store) -> None:
    add_entity(store, "f")
    metadata = FileMetadata(
        entity_id="f",
        size_bytes=1234,
        ext=".py",
        index_status="content",
        access_status="ok",
        extraction_status="ok",
        content_hash="abc",
    )
    store.set_file_metadata(metadata)

    loaded = store.get_file_metadata("f")
    assert loaded is not None
    assert loaded.size_bytes == 1234
    assert loaded.ext == ".py"
    assert loaded.content_hash == "abc"

    store.set_file_metadata(
        FileMetadata(entity_id="f", size_bytes=999, index_status="embedded")
    )
    updated = store.get_file_metadata("f")
    assert updated is not None
    assert updated.size_bytes == 999
    assert updated.index_status == "embedded"


def test_statistics_shape(store) -> None:
    add_entity(store, "p", entity_type="project", name="proj")
    add_entity(store, "f", path=None)
    add_edge(store, "p", "f", "CONTAINS")

    stats = store.get_graph_statistics()
    assert stats["entities_total"] == 2
    assert stats["relations_total"] == 1
    assert stats["entities_by_type"]["project"] == 1
    assert stats["relations_by_type"]["CONTAINS"] == 1
    assert stats["schema_version"] == 1
