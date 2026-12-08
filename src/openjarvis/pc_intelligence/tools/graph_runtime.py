"""Lazy graph-backed runtime shared by the PC Intelligence tools.

Embedding models are never imported at startup. A tool that actually needs
semantic retrieval builds the configured embedder on first use and falls back
to deterministic hash vectors when no local model is available. The SQLite
knowledge graph stays authoritative; FAISS is a derived index.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional, Tuple

from openjarvis.pc_intelligence.graph import GraphStore
from openjarvis.pc_intelligence.retrieval.embeddings import build_embedder
from openjarvis.pc_intelligence.retrieval.vector_index import (
    get_index,
    release_idle_indexes,
)

_EMBEDDER_LOCK = threading.Lock()
_EMBEDDER_CACHE_KEY: tuple | None = None
_EMBEDDER_CACHE_CHOICE = None


def load_config():
    """Return the PC Intelligence config, preferring the main app config."""
    try:
        from openjarvis.core.config import load_config as load_main

        main = load_main()
        pc_config = getattr(main, "pc_intelligence", None)
        if pc_config is not None:
            return pc_config
    except Exception:  # noqa: BLE001 - tools must work with defaults
        pass
    from openjarvis.pc_intelligence.config import load_pc_intelligence_config

    return load_pc_intelligence_config()


def graph_path(config) -> Path:
    return Path(config.indexing.graph_db_path).expanduser()


def _get_embedder_choice(config):
    global _EMBEDDER_CACHE_KEY, _EMBEDDER_CACHE_CHOICE
    key = (
        getattr(config, "embedding_backend", "auto"),
        getattr(config, "embedding_model", "all-MiniLM-L6-v2"),
        getattr(config, "ollama_model", "nomic-embed-text"),
        getattr(config, "ollama_url", "http://127.0.0.1:11434"),
        getattr(config, "embedding_dim", 384),
    )
    with _EMBEDDER_LOCK:
        if key != _EMBEDDER_CACHE_KEY:
            _EMBEDDER_CACHE_CHOICE = build_embedder(config)
            _EMBEDDER_CACHE_KEY = key
        return _EMBEDDER_CACHE_CHOICE


@dataclass
class GraphRuntime:
    config: object
    store: GraphStore
    embedder: object
    index: object
    warnings: Tuple[str, ...] = ()

    @property
    def semantic_ready(self) -> bool:
        return self.embedder is not None and self.index is not None


@contextmanager
def graph_runtime(
    *,
    embeddings: bool = True,
    require_existing: bool = False,
) -> Iterator[Optional[GraphRuntime]]:
    """Open the knowledge graph, optionally with a lazy embedder and FAISS.

    ``require_existing`` yields ``None`` when the database has not been created
    yet, so read-only search tools can fall back without creating state.
    """
    config = load_config()
    path = graph_path(config)
    if require_existing and not path.exists():
        yield None
        return

    # Drop FAISS handles that have been idle; SQLite is authoritative.
    release_idle_indexes()

    store = GraphStore(path)
    embedder = None
    index = None
    warnings: Tuple[str, ...] = ()
    if embeddings and getattr(config.retrieval, "semantic_enabled", True):
        try:
            choice = _get_embedder_choice(config.retrieval)
            embedder = choice.embedder
            warnings = choice.warnings
            index = get_index(config.retrieval.index_path)
        except Exception as exc:  # noqa: BLE001 - degrade to lexical-only
            warnings = (f"semantic backend unavailable: {exc}",)

    runtime = GraphRuntime(config, store, embedder, index, warnings)
    try:
        yield runtime
    finally:
        store.close()


__all__ = ["GraphRuntime", "graph_path", "graph_runtime", "load_config"]
