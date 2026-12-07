"""Opt-in performance benchmarks (real measurements only).

Run with::

    OPENJARVIS_RUN_PERF=1 python -m pytest tests/pc_intelligence/test_performance.py -s

The assertions are deliberately loose ceilings; the printed numbers are the
ones recorded in ``PERFORMANCE_BENCHMARKS.md``. Nothing here runs in the
default test lane.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from openjarvis.pc_intelligence.graph.scanner import Scanner, ScanOptions
from openjarvis.pc_intelligence.indexing.incremental import Indexer
from openjarvis.pc_intelligence.retrieval.embeddings import HashEmbedder
from openjarvis.pc_intelligence.retrieval.vector_index import VectorIndex
from openjarvis.pc_intelligence.security.policy import PCPolicy

pytestmark = pytest.mark.slow

RUN = os.environ.get("OPENJARVIS_RUN_PERF") == "1"
skip_unless_enabled = pytest.mark.skipif(
    not RUN, reason="set OPENJARVIS_RUN_PERF=1 to run benchmarks"
)


def _percentiles(samples: list[float]) -> tuple[float, float]:
    ordered = sorted(samples)
    if not ordered:
        return 0.0, 0.0

    def pick(p: float) -> float:
        index = min(len(ordered) - 1, int(round(p * (len(ordered) - 1))))
        return ordered[index]

    return pick(0.5), pick(0.95)


def _size_mb(path: Path) -> float:
    return round(path.stat().st_size / (1024 * 1024), 3) if path.exists() else 0.0


def _build_tree(root: Path, *, dirs: int, files_per_dir: int) -> int:
    total = 0
    for directory in range(dirs):
        folder = root / f"module_{directory:03d}"
        folder.mkdir(parents=True)
        for index in range(files_per_dir):
            lines = [
                f"# module {directory} file {index}",
                f"def handler_{index}(value):",
                f"    return value * {index + 1}",
                f"TOKEN_{directory}_{index} = 'payload'",
            ]
            (folder / f"file_{index:03d}.py").write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
            total += 1
    return total


@skip_unless_enabled
def test_scan_and_incremental_rescan(tmp_path) -> None:
    store_path = tmp_path / "graph.db"
    from openjarvis.pc_intelligence.graph import GraphStore

    root = tmp_path / "bench"
    root.mkdir()
    file_count = _build_tree(root, dirs=100, files_per_dir=20)
    assert file_count == 2_000

    store = GraphStore(store_path)
    try:
        policy = PCPolicy([root])
        options = ScanOptions(
            max_files=10_000, max_seconds=600.0, excluded_fragments=()
        )
        scanner = Scanner(store, policy, options=options, roots=[root])
        indexer = Indexer(
            store,
            policy,
            scanner=scanner,
            embedder=HashEmbedder(dim=64),
            index=VectorIndex(tmp_path / "vectors.faiss", dim=64),
        )

        started = time.perf_counter()
        first = indexer.scan()
        cold = time.perf_counter() - started

        started = time.perf_counter()
        second = indexer.scan()
        warm = time.perf_counter() - started

        stats = store.get_graph_statistics()
        payload = {
            "files": file_count,
            "cold_scan_seconds": round(cold, 3),
            "cold_files_per_second": round(file_count / cold, 1),
            "warm_scan_seconds": round(warm, 3),
            "warm_files_per_second": round(file_count / warm, 1),
            "unchanged": second.scan.unchanged_count,
            "chunks": stats["chunks_total"],
            "embeddings": stats["embeddings_total"],
            "db_size_mb": _size_mb(store_path),
            "faiss_size_mb": _size_mb(tmp_path / "vectors.faiss"),
        }
        print("PERF_SCAN " + json.dumps(payload))

        assert first.scan.stop_reason == "completed"
        assert second.scan.unchanged_count == file_count
        assert cold < 600.0
        assert warm < cold
    finally:
        store.close()


@skip_unless_enabled
def test_fts_query_latency(tmp_path) -> None:
    from openjarvis.pc_intelligence.graph import GraphStore
    from openjarvis.pc_intelligence.graph.models import Chunk
    from tests.pc_intelligence.helpers import add_entity

    store = GraphStore(tmp_path / "graph.db")
    try:
        for index in range(2_000):
            entity_id = f"f{index}"
            add_entity(store, entity_id, name=f"doc_{index}.py")
            store.replace_chunks(
                entity_id,
                [
                    Chunk(
                        entity_id=entity_id,
                        chunk_index=0,
                        text=(
                            f"document {index} discusses indexing and "
                            f"retrieval token_{index}"
                        ),
                    )
                ],
            )

        queries = ["indexing", "retrieval", "token_1999"] * 20
        samples: list[float] = []
        hits = 0
        started = time.perf_counter()
        for query in queries:
            query_started = time.perf_counter()
            hits += len(store.search_fts(query, limit=20))
            samples.append(time.perf_counter() - query_started)
        elapsed = time.perf_counter() - started
        p50, p95 = _percentiles(samples)

        payload = {
            "chunks": 2_000,
            "queries": len(queries),
            "total_seconds": round(elapsed, 3),
            "mean_ms": round(elapsed / len(queries) * 1000, 2),
            "p50_ms": round(p50 * 1000, 2),
            "p95_ms": round(p95 * 1000, 2),
            "hits": hits,
            "db_size_mb": _size_mb(tmp_path / "graph.db"),
        }
        print("PERF_FTS " + json.dumps(payload))

        assert hits > 0
        assert elapsed / len(queries) < 0.5
    finally:
        store.close()
