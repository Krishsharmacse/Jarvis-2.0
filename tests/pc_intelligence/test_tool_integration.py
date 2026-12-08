"""Phase 8 tests: existing tools answer from the knowledge graph."""

from __future__ import annotations

import pytest

from openjarvis.pc_intelligence.config import PCIntelligenceConfig
from openjarvis.pc_intelligence.security import tool_guard
from openjarvis.pc_intelligence.security.policy import PCPolicy
from openjarvis.pc_intelligence.tools import graph_runtime

faiss = pytest.importorskip("faiss")


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    src = root / "src"
    docs = root / "docs"
    src.mkdir(parents=True)
    docs.mkdir()

    (src / "alpha.py").write_text(
        "def alpha_handler():\n    return 'unique_needle_token'\n"
    )
    (src / "beta.py").write_text("def beta():\n    return 2\n")
    (docs / "notes.txt").write_text(
        "Deployment notes mention unique_needle_token and PostgreSQL.\n"
    )
    # Two identical files so the duplicate tool has something to find.
    payload = "x" * 4096
    (root / "copy_a.txt").write_text(payload)
    (root / "copy_b.txt").write_text(payload)

    config = PCIntelligenceConfig()
    config.indexing.graph_db_path = str(tmp_path / "knowledge_graph.db")
    config.indexing.embed_on_scan = True
    config.retrieval.index_path = str(tmp_path / "pc_vectors.faiss")
    config.retrieval.embedding_backend = "hash"
    config.retrieval.semantic_enabled = True
    monkeypatch.setattr(graph_runtime, "load_config", lambda: config)

    policy = PCPolicy([root])
    monkeypatch.setattr(tool_guard, "_POLICY", policy)

    yield root, config

    tool_guard.reset_tool_policy()


def _index(root):
    from openjarvis.pc_intelligence.tools.semantic import IndexDirectoryTool

    result = IndexDirectoryTool().execute(
        path=str(root), extensions=[".py", ".txt", ".bin"]
    )
    assert result.success is True, result.content
    return result


def test_find_file_answers_from_graph_after_source_is_gone(workspace) -> None:
    from openjarvis.pc_intelligence.tools.filesystem import FindFileTool

    root, _config = workspace
    _index(root)

    result = FindFileTool().execute(pattern="alpha.py", root=str(root))
    assert result.success is True
    assert result.metadata["source"] == "graph"
    assert result.metadata["count"] == 1

    # The index remembers the file even if it disappears from disk.
    (root / "src" / "alpha.py").unlink()
    again = FindFileTool().execute(pattern="alpha.py", root=str(root))
    assert again.metadata["source"] == "graph"
    assert again.metadata["count"] == 1


def test_search_files_uses_fts(workspace) -> None:
    from openjarvis.pc_intelligence.tools.filesystem import SearchFilesTool

    root, _config = workspace
    _index(root)

    result = SearchFilesTool().execute(
        pattern="unique_needle_token", root=str(root)
    )
    assert result.success is True
    assert result.metadata["source"] == "graph"
    paths = {hit["path"] for hit in result.metadata["results"]}
    assert any(path.endswith("alpha.py") for path in paths)


def test_list_directory_uses_graph(workspace) -> None:
    from openjarvis.pc_intelligence.tools.filesystem import ListDirectoryTool

    root, _config = workspace
    _index(root)

    result = ListDirectoryTool().execute(path=str(root / "src"))
    assert result.success is True
    assert result.metadata["source"] == "graph"
    names = {item["name"] for item in result.metadata["results"]}
    assert {"alpha.py", "beta.py"} <= names


def test_duplicates_respect_root_and_min_size(workspace) -> None:
    from openjarvis.pc_intelligence.tools.filesystem import (
        FindDuplicateFilesTool,
    )

    root, _config = workspace
    _index(root)

    # The duplicate copies live at the workspace root, not under src/.
    scoped = FindDuplicateFilesTool().execute(
        root=str(root / "src"), min_size_mb=0.001
    )
    assert scoped.success is True
    assert scoped.metadata["count"] == 0

    # Each copy is ~4 KB, so a 1 MB floor must exclude the pair.
    too_small = FindDuplicateFilesTool().execute(
        root=str(root), min_size_mb=1
    )
    assert too_small.metadata["count"] == 0

    # With the right root and floor, the graph reports the pair.
    found = FindDuplicateFilesTool().execute(
        root=str(root), min_size_mb=0.001
    )
    assert found.metadata["source"] == "graph"
    assert found.metadata["count"] >= 1


def test_recent_large_and_duplicates_use_graph(workspace) -> None:
    from openjarvis.pc_intelligence.tools.filesystem import (
        FindDuplicateFilesTool,
        FindLargeFilesTool,
        GetRecentFilesTool,
    )

    root, _config = workspace
    _index(root)

    recent = GetRecentFilesTool().execute(root=str(root), limit=10)
    assert recent.metadata["source"] == "graph"
    assert recent.metadata["count"] >= 1

    large = FindLargeFilesTool().execute(
        root=str(root), min_size_mb=0.001, limit=10
    )
    assert large.metadata["source"] == "graph"
    assert any(
        item["name"] == "copy_a.txt" for item in large.metadata["results"]
    )

    duplicates = FindDuplicateFilesTool().execute(
        root=str(root), min_size_mb=0.001
    )
    assert duplicates.metadata["source"] == "graph"
    assert duplicates.metadata["count"] >= 1


def test_directory_tree_uses_graph(workspace) -> None:
    from openjarvis.pc_intelligence.tools.filesystem import (
        GetDirectoryTreeTool,
    )

    root, _config = workspace
    _index(root)

    result = GetDirectoryTreeTool().execute(path=str(root), max_depth=2)
    assert result.success is True
    assert result.metadata["source"] == "graph"
    assert "alpha.py" in result.content


def test_search_documents_uses_fts(workspace) -> None:
    from openjarvis.pc_intelligence.tools.document import (
        SearchDocumentsTool,
    )

    root, _config = workspace
    _index(root)

    result = SearchDocumentsTool().execute(
        pattern="unique_needle_token", root=str(root)
    )
    assert result.success is True
    assert result.metadata["source"] == "graph"


def test_semantic_search_uses_pipeline(workspace) -> None:
    from openjarvis.pc_intelligence.tools.semantic import SemanticSearchTool

    root, _config = workspace
    _index(root)

    result = SemanticSearchTool().execute(
        query="unique_needle_token PostgreSQL deployment", top_k=5
    )
    assert result.success is True
    assert result.metadata["source"] == "graph"
    assert result.metadata["count"] >= 1


def test_graph_runtime_reuses_configured_embedder(workspace, monkeypatch) -> None:
    from types import SimpleNamespace

    _root, config = workspace
    calls = []
    choice = SimpleNamespace(embedder=object(), warnings=())

    def build(retrieval_config):
        calls.append(retrieval_config)
        return choice

    monkeypatch.setattr(graph_runtime, "build_embedder", build)
    monkeypatch.setattr(graph_runtime, "_EMBEDDER_CACHE_KEY", None)
    monkeypatch.setattr(graph_runtime, "_EMBEDDER_CACHE_CHOICE", None)

    with graph_runtime.graph_runtime() as first:
        assert first.embedder is choice.embedder
    with graph_runtime.graph_runtime() as second:
        assert second.embedder is choice.embedder

    assert len(calls) == 1


def test_index_stats_report_graph(workspace) -> None:
    from openjarvis.pc_intelligence.tools.semantic import GetIndexStatsTool

    root, _config = workspace
    _index(root)

    result = GetIndexStatsTool().execute()
    assert result.success is True
    assert result.metadata["source"] == "graph"
    assert result.metadata["entities_total"] >= 1
    assert result.metadata["chunks_total"] >= 1


def test_rebuild_index_reembeds_from_graph(workspace) -> None:
    from openjarvis.pc_intelligence.tools.semantic import RebuildIndexTool

    root, _config = workspace
    _index(root)

    result = RebuildIndexTool().execute(confirm=True)
    assert result.success is True
    assert result.metadata["source"] == "graph"
    assert result.metadata["embedded"] >= 1


def test_unknown_paths_do_not_touch_home(workspace, monkeypatch) -> None:
    """A tool with no root uses approved roots, never Path.home()."""
    from pathlib import Path

    from openjarvis.pc_intelligence.tools.filesystem import GetRecentFilesTool

    root, _config = workspace
    _index(root)

    called = {"home": False}
    original = Path.home

    def fake_home(*args, **kwargs):
        called["home"] = True
        return original(*args, **kwargs)

    monkeypatch.setattr(Path, "home", fake_home)
    result = GetRecentFilesTool().execute(limit=5)
    assert result.success is True
    assert called["home"] is False
