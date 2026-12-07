"""Bounded discovery scanner tests (temporary trees only)."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import pytest

from openjarvis.pc_intelligence.graph import identity
from openjarvis.pc_intelligence.graph.errors import (
    NoApprovedRootsError,
    ScanInProgressError,
)
from openjarvis.pc_intelligence.graph.scanner import Scanner, ScanOptions
from openjarvis.pc_intelligence.security.policy import PCPolicy


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    (root / "src").mkdir(parents=True)
    (root / "docs").mkdir()
    (root / "node_modules").mkdir()
    (root / "src" / "auth.ts").write_text(
        "export function login() { /* authentication */ }\n", encoding="utf-8"
    )
    (root / "src" / "data.json").write_text('{"a": 1}\n', encoding="utf-8")
    (root / "README.md").write_text("# Readme\nhello world\n", encoding="utf-8")
    (root / "notes.txt").write_text("alpha beta gamma\n", encoding="utf-8")
    (root / ".env").write_text("SECRET_TOKEN=xyz\n", encoding="utf-8")
    (root / "node_modules" / "lib.js").write_text(
        "module.exports = 1\n", encoding="utf-8"
    )
    (root / "image.bin").write_bytes(b"\x00\x01\x02binary")
    return root


def _scanner(store, root: Path, **options) -> Scanner:
    settings = {
        "max_depth": 5,
        "max_files": 100,
        "max_seconds": 10,
        "checkpoint_every": 2,
    }
    settings.update(options)
    return Scanner(
        store,
        PCPolicy([root]),
        options=ScanOptions(**settings),
        roots=[root],
    )


def test_scan_indexes_metadata_and_content(store, tree) -> None:
    report = _scanner(store, tree).scan()

    assert report.stop_reason == "completed"
    assert report.cancelled is False
    assert report.truncated is False
    assert report.files_seen >= 6
    assert report.content_count >= 3

    auth_path = tree / "src" / "auth.ts"
    entity = store.get_entity_by_path(auth_path)
    assert entity is not None
    assert entity.entity_type == "file"
    assert entity.parent_id == identity.file_entity_id(tree / "src")

    metadata = store.get_file_metadata(entity.entity_id)
    assert metadata.index_status == "content"
    assert metadata.ext == ".ts"
    assert metadata.content_hash

    hits = store.search_fts("authentication")
    assert [hit.name for hit in hits] == ["auth.ts"]
    assert hits[0].path


def test_scan_records_directories(store, tree) -> None:
    _scanner(store, tree).scan()
    directory = store.get_entity_by_path(tree / "src")
    assert directory is not None
    assert directory.entity_type == "directory"
    assert directory.parent_id == identity.file_entity_id(tree)


def test_sensitive_file_is_denied_and_not_indexed(store, tree) -> None:
    report = _scanner(store, tree).scan()

    assert report.denied_count >= 1
    assert report.error_count == 0
    entity = store.get_entity_by_path(tree / ".env")
    assert entity is not None
    metadata = store.get_file_metadata(entity.entity_id)
    assert metadata.index_status == "denied"
    assert store.get_chunks(entity.entity_id) == []
    assert store.search_fts("SECRET_TOKEN") == []


def test_denied_paths_can_be_hidden(store, tree) -> None:
    _scanner(store, tree, store_denied_paths=False).scan()
    assert store.get_entity_by_path(tree / ".env") is None


def test_excluded_directories_are_not_walked(store, tree) -> None:
    report = _scanner(store, tree).scan()
    assert store.get_entity_by_path(tree / "node_modules" / "lib.js") is None
    assert report.skipped_count >= 1


def test_binary_file_gets_metadata_only(store, tree) -> None:
    _scanner(store, tree).scan()
    entity = store.get_entity_by_path(tree / "image.bin")
    assert entity is not None
    metadata = store.get_file_metadata(entity.entity_id)
    assert metadata.index_status == "metadata"
    assert store.get_chunks(entity.entity_id) == []


def test_second_scan_is_incremental(store, tree) -> None:
    _scanner(store, tree).scan()
    second = _scanner(store, tree).scan()

    assert second.stop_reason == "completed"
    assert second.unchanged_count >= 5
    assert second.metadata_count == 0
    assert second.content_count == 0


def test_modified_file_is_reindexed(store, tree) -> None:
    _scanner(store, tree).scan()
    assert store.search_fts("alpha")

    notes = tree / "notes.txt"
    notes.write_text("delta epsilon\n", encoding="utf-8")
    future = time.time() + 10
    os.utime(notes, (future, future))

    report = _scanner(store, tree).scan()
    assert report.content_count == 1
    assert store.search_fts("alpha") == []
    assert len(store.search_fts("delta")) == 1


def test_max_files_budget_truncates(store, tree) -> None:
    report = _scanner(store, tree, max_files=2).scan()
    assert report.truncated is True
    assert report.stop_reason == "max_files"
    assert report.files_seen == 2


def test_cancellation_stops_scan(store, tree) -> None:
    cancel = threading.Event()
    cancel.set()
    report = _scanner(store, tree).scan(cancel_event=cancel)
    assert report.cancelled is True
    assert report.stop_reason == "cancelled"


def test_checkpoint_and_scan_state_are_written(store, tree) -> None:
    report = _scanner(store, tree).scan()

    assert store.get_index_state("scan_id") == report.scan_id
    assert store.get_index_state("scan_status") == "completed"
    cursor = store.get_index_state("scan_cursor")
    assert cursor is not None
    payload = json.loads(cursor)
    assert payload["path"]
    assert payload["files_seen"] >= 1


def test_scan_requires_roots(store) -> None:
    scanner = Scanner(store, PCPolicy([]), options=ScanOptions())
    with pytest.raises(NoApprovedRootsError):
        scanner.scan()


def test_root_outside_policy_is_recorded_not_scanned(store, tree, tmp_path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    scanner = Scanner(store, PCPolicy([other]), options=ScanOptions())
    report = scanner.scan(roots=[tree])

    assert report.error_count == 1
    assert report.files_seen == 0
    assert store.get_graph_statistics()["scan_errors_total"] == 1


def test_concurrent_scan_is_rejected(store, tree) -> None:
    store.set_index_state("scan_running", "1")
    store.set_index_state("scan_heartbeat", str(time.time()))
    with pytest.raises(ScanInProgressError):
        _scanner(store, tree).scan()


def test_stale_scan_lock_is_reclaimed(store, tree) -> None:
    store.set_index_state("scan_running", "1")
    store.set_index_state("scan_heartbeat", str(time.time() - 10_000))
    report = _scanner(store, tree).scan()
    assert report.stop_reason == "completed"
    assert store.get_index_state("scan_running") == "0"


def test_report_is_serialisable(store, tree) -> None:
    report = _scanner(store, tree).scan()
    payload = report.as_dict()
    assert payload["scan_id"] == report.scan_id
    assert payload["roots"] == [str(tree)]
    assert payload["previous_cursor"] == ""
    assert isinstance(payload["elapsed_seconds"], float)


def test_chunk_line_numbers_are_recorded(store, tree) -> None:
    _scanner(store, tree).scan()
    entity = store.get_entity_by_path(tree / "notes.txt")
    chunks = store.get_chunks(entity.entity_id)
    assert chunks
    assert chunks[0].start_line == 1
    assert chunks[0].end_line == 1
