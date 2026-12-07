"""Incremental indexing tests (hash reuse, rename, delete, resume)."""

from __future__ import annotations

import os
import time

import pytest

from openjarvis.pc_intelligence.graph.scanner import Scanner, ScanOptions
from openjarvis.pc_intelligence.indexing.incremental import Indexer
from openjarvis.pc_intelligence.retrieval.embeddings import HashEmbedder
from openjarvis.pc_intelligence.retrieval.vector_index import VectorIndex
from openjarvis.pc_intelligence.security.policy import PCPolicy

faiss = pytest.importorskip("faiss")


class Env:
    def __init__(self, root, store, tmp_path, policy, max_files=5000):
        self.root = root
        self.store = store
        self.policy = policy
        self.options = ScanOptions(
            max_files=max_files,
            max_seconds=60.0,
            excluded_fragments=(),
        )
        self.scanner = Scanner(
            store, policy, options=self.options, roots=[root]
        )
        self.embedder = HashEmbedder(dim=64)
        self.index = VectorIndex(tmp_path / "vectors.faiss", dim=64)
        self.indexer = Indexer(
            store,
            policy,
            scanner=self.scanner,
            embedder=self.embedder,
            index=self.index,
        )

    def with_max_files(self, max_files):
        return Env(
            self.root,
            self.store,
            self.index.path.parent,
            self.policy,
            max_files=max_files,
        )


def make_env(tmp_path, store, max_files=5000) -> Env:
    root = tmp_path / "tree"
    root.mkdir()
    policy = PCPolicy([root])
    return Env(root, store, tmp_path, policy, max_files=max_files)


def test_first_scan_indexes_and_second_scan_embeds_nothing(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    (env.root / "a.py").write_text("print('alpha')\n")
    (env.root / "b.py").write_text("print('beta')\n")

    first = env.indexer.scan()
    assert first.scan.content_count == 2
    assert first.embedded == 2

    second = env.indexer.scan()
    assert second.scan.unchanged_count == 2
    assert second.scan.metadata_count == 0
    assert second.embedded == 0


def test_changing_one_line_reembeds_one_chunk(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    path = env.root / "big.py"
    lines = [f"value_{index} = {index}\n" for index in range(40)]
    path.write_text("".join(lines))

    first = env.indexer.scan()
    assert first.embedded == 1

    chunks_before = store.get_chunks(
        next(
            entity.entity_id
            for entity in store.find_entities(name_contains="big.py")
        )
    )
    lines[20] = "value_20 = 999\n"
    path.write_text("".join(lines))
    time.sleep(0.01)

    second = env.indexer.scan()
    assert second.scan.chunks_updated == 1
    assert second.scan.chunks_added == 0
    assert second.embedded == 1

    entity_id = next(
        entity.entity_id
        for entity in store.find_entities(name_contains="big.py")
    )
    chunks_after = store.get_chunks(entity_id)
    assert len(chunks_after) == len(chunks_before)
    assert chunks_after[0].id == chunks_before[0].id


def test_touch_only_does_not_reembed(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    path = env.root / "a.py"
    path.write_text("print('alpha')\n")
    env.indexer.scan()

    time.sleep(0.01)
    os.utime(path, None)
    second = env.indexer.scan()
    assert second.embedded == 0
    assert second.scan.chunks_updated == 0


def test_rename_reuses_embeddings(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    old = env.root / "old_name.py"
    new = env.root / "new_name.py"
    old.write_text("def authenticate():\n    return True\n")
    first = env.indexer.scan()
    assert first.embedded == 1

    old.rename(new)
    second = env.indexer.scan()

    assert second.reconcile.renamed == 1
    assert second.embedded == 0
    assert second.reconcile.embeddings_reused >= 1

    matches = store.find_entities(name_contains="new_name.py")
    assert len(matches) == 1
    assert store.get_entity(matches[0].entity_id) is not None
    assert store.get_entity_by_path(old) is None


def test_delete_removes_from_fts_and_marks_missing(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    path = env.root / "secret_note.py"
    path.write_text("unique_needle_identifier = 1\n")
    env.indexer.scan()
    entity_id = store.find_entities(name_contains="secret_note.py")[0].entity_id
    assert store.search_fts("unique_needle_identifier")

    path.unlink()
    second = env.indexer.scan()

    assert second.reconcile.deleted == 1
    assert store.search_fts("unique_needle_identifier") == []
    metadata = store.get_file_metadata(entity_id)
    assert metadata.index_status == "missing"


def test_partial_scan_does_not_delete_unseen_files(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    for index in range(4):
        (env.root / f"file{index}.py").write_text(f"value = {index}\n")
    env.indexer.scan()

    partial = env.with_max_files(1).indexer.scan()
    assert partial.reconcile.deferred is True
    assert partial.reconcile.deleted == 0
    assert len(store.find_entities(name_contains="file")) == 4


def test_interrupted_scan_resumes(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    for index in range(4):
        (env.root / f"file{index}.py").write_text(f"value = {index}\n")

    partial = env.with_max_files(1).indexer.scan()
    assert partial.scan.stop_reason == "max_files"
    assert store.get_index_state("scan_cursor")

    resumed = env.indexer.scan(resume=True)
    assert resumed.resumed_from
    assert resumed.scan.stop_reason == "completed"
    indexed = [
        entity
        for entity in store.find_entities(name_contains="file")
        if store.get_file_metadata(entity.entity_id).index_status
        in ("content", "embedded")
    ]
    assert len(indexed) == 4


def test_completed_scan_clears_cursor(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    (env.root / "a.py").write_text("value = 1\n")
    env.indexer.scan()
    assert store.get_index_state("scan_cursor") in (None, "")


def test_reconcile_interval_is_configurable(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    assert env.indexer.reconcile_interval_seconds == 15 * 60
    assert env.indexer.should_reconcile() is True


def test_hashes_are_recorded(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    path = env.root / "a.py"
    path.write_text("value = 1\n")
    env.indexer.scan()
    entity_id = store.find_entities(name_contains="a.py")[0].entity_id
    stored = store.get_file_hash(entity_id)
    assert stored is not None
    assert stored["quick_hash"]
    assert stored["content_hash"]


def test_metadata_status_is_preserved_for_large_file(tmp_path, store) -> None:
    env = make_env(tmp_path, store)
    env.options.max_index_bytes = 10
    env.scanner.options.max_index_bytes = 10
    (env.root / "big.py").write_text("x = 1\n" * 100)
    report = env.indexer.scan()
    assert report.scan.metadata_count == 1
    assert report.scan.content_count == 0
    entity_id = store.find_entities(name_contains="big.py")[0].entity_id
    assert store.get_file_metadata(entity_id).index_status == "metadata"
