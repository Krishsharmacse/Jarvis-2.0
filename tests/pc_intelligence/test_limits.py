"""Phase 9 tests: resource limits, partial results and idle release."""

from __future__ import annotations

from pathlib import Path

import pytest

from openjarvis.pc_intelligence.config import PCIntelligenceConfig
from openjarvis.pc_intelligence.graph.scanner import Scanner, ScanOptions
from openjarvis.pc_intelligence.security.policy import PCPolicy


def _tree(tmp_path: Path, files: int = 5) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    for index in range(files):
        (root / f"file{index}.py").write_text(f"value = {index}\n")
    return root


def test_scan_options_take_the_stricter_limits() -> None:
    config = PCIntelligenceConfig()
    config.limits.max_scan_seconds = 5
    config.limits.max_index_file_bytes = 1_000
    config.limits.max_file_bytes = 2_000
    config.limits.max_rss_mb = 256

    options = ScanOptions.from_config(config)
    assert options.max_seconds <= 5
    assert options.max_index_bytes <= 1_000
    assert options.max_read_bytes <= 2_000
    assert options.max_rss_mb == 256


def test_max_files_returns_partial_with_warning(store, tmp_path) -> None:
    root = _tree(tmp_path)
    options = ScanOptions(
        max_files=2, max_seconds=30.0, excluded_fragments=()
    )
    report = Scanner(
        store, PCPolicy([root]), options=options, roots=[root]
    ).scan()

    assert report.stop_reason == "max_files"
    assert report.truncated is True
    assert report.warnings
    assert "partial" in report.warnings[0].lower()


def test_rss_ceiling_stops_scan(store, tmp_path, monkeypatch) -> None:
    from openjarvis.pc_intelligence.graph import scanner as scanner_module

    root = _tree(tmp_path)
    monkeypatch.setattr(scanner_module, "_rss_mb", lambda: 9_999.0)
    options = ScanOptions(
        max_rss_mb=100, max_seconds=30.0, excluded_fragments=()
    )
    report = Scanner(
        store, PCPolicy([root]), options=options, roots=[root]
    ).scan()

    assert report.stop_reason == "max_rss"
    assert report.truncated is True
    assert report.warnings
    assert report.files_seen == 0


def test_cancelled_scan_reports_partial(store, tmp_path) -> None:
    import threading

    root = _tree(tmp_path)
    event = threading.Event()
    event.set()
    options = ScanOptions(max_seconds=30.0, excluded_fragments=())
    report = Scanner(
        store, PCPolicy([root]), options=options, roots=[root]
    ).scan(cancel_event=event)

    assert report.cancelled is True
    assert report.warnings
    assert "cancelled" in report.warnings[0]


def test_release_idle_indexes(tmp_path) -> None:
    from openjarvis.pc_intelligence.retrieval.vector_index import (
        clear_index_cache,
        get_index,
        release_idle_indexes,
    )

    clear_index_cache()
    index = get_index(tmp_path / "vectors.faiss", dim=4)
    index.add([[1.0, 0.0, 0.0, 0.0]])
    index.save()
    assert index._index is not None

    index.last_used -= 10_000
    released = release_idle_indexes(300.0)
    assert released == 1
    assert index._index is None
    # The file is still on disk; a later search reloads it lazily.
    assert index.path.exists()
    clear_index_cache()


def test_find_file_never_builds_an_embedder(tmp_path, monkeypatch) -> None:
    from openjarvis.pc_intelligence.graph import GraphStore, identity
    from openjarvis.pc_intelligence.graph.models import Entity
    from openjarvis.pc_intelligence.security import tool_guard
    from openjarvis.pc_intelligence.tools import graph_runtime
    from openjarvis.pc_intelligence.tools.filesystem import FindFileTool

    root = tmp_path / "workspace"
    root.mkdir()
    (root / "alpha.py").write_text("value = 1\n")

    config = PCIntelligenceConfig()
    config.indexing.graph_db_path = str(tmp_path / "kg.db")
    monkeypatch.setattr(graph_runtime, "load_config", lambda: config)
    monkeypatch.setattr(
        graph_runtime,
        "build_embedder",
        lambda *args, **kwargs: pytest.fail("embedder must stay lazy"),
    )
    monkeypatch.setattr(tool_guard, "_POLICY", PCPolicy([root]))

    graph = GraphStore(tmp_path / "kg.db")
    try:
        graph.upsert_entity(
            Entity(
                entity_id="file:alpha",
                entity_type="file",
                name="alpha.py",
                canonical_path=identity.canonical_path(root / "alpha.py"),
                path_hash=identity.path_hash(root / "alpha.py"),
                properties={"display_path": str(root / "alpha.py")},
            )
        )
    finally:
        graph.close()

    try:
        result = FindFileTool().execute(pattern="alpha.py", root=str(root))
    finally:
        tool_guard.reset_tool_policy()

    assert result.success is True
    assert result.metadata["source"] == "graph"


def test_pipeline_caps_results_with_warning(store) -> None:
    from openjarvis.pc_intelligence.config import RetrievalConfig
    from openjarvis.pc_intelligence.retrieval.pipeline import RetrievalPipeline

    pipeline = RetrievalPipeline(
        store, config=RetrievalConfig(max_results=5)
    )
    result = pipeline.search("anything", limit=50)
    assert any("capped" in warning for warning in result.warnings)
