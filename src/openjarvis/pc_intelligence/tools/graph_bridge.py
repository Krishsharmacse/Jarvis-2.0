"""Graph-first lookups shared by the existing PC tools.

Every helper here reads the knowledge graph only. Callers fall back to a live
walk when the graph is absent or has no answer, so the tools keep working
before the first scan without ever walking the home directory implicitly.
"""

from __future__ import annotations

import fnmatch
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator, List, Optional

from openjarvis.pc_intelligence.graph import GraphStore
from openjarvis.pc_intelligence.graph.models import Entity, FileMetadata


def graph_db_path(config=None) -> Path:
    if config is None:
        from .graph_runtime import load_config

        config = load_config()
    return Path(config.indexing.graph_db_path).expanduser()


@contextmanager
def open_graph_store(config=None) -> Iterator[Optional[GraphStore]]:
    """Open the graph only when it already exists; never create it here."""
    path = graph_db_path(config)
    if not path.exists():
        yield None
        return
    store = GraphStore(path)
    try:
        yield store
    finally:
        store.close()


def entity_dict(store: GraphStore, entity: Entity) -> dict:
    metadata = store.get_file_metadata(entity.entity_id)
    return {
        "entity_id": entity.entity_id,
        "name": entity.name,
        "type": entity.entity_type,
        "path": entity.display_path,
        "size_bytes": metadata.size_bytes if metadata else None,
        "modified_at": metadata.modified_at if metadata else None,
        "index_status": metadata.index_status if metadata else None,
    }


def _matches(name: str, pattern: str) -> bool:
    lowered = name.lower()
    pattern = (pattern or "").lower()
    if any(character in pattern for character in "*?["):
        return fnmatch.fnmatchcase(lowered, pattern)
    return pattern in lowered


def find_entities(
    store: GraphStore,
    pattern: str,
    *,
    entity_type: Optional[str] = None,
    root: Optional[str] = None,
    limit: int = 100,
) -> List[Entity]:
    candidates = store.find_entities(
        entity_type=entity_type, path_prefix=root, limit=5000
    )
    matches = [entity for entity in candidates if _matches(entity.name, pattern)]
    matches.sort(key=lambda entity: (entity.name.lower(), entity.canonical_path or ""))
    return matches[: max(1, limit)]


def search_content(
    store: GraphStore,
    query: str,
    *,
    root: Optional[str] = None,
    extensions: Optional[Iterable[str]] = None,
    limit: int = 50,
) -> List[dict]:
    try:
        hits = store.search_fts(query, limit=max(1, limit) * 3)
    except Exception:  # noqa: BLE001 - FTS syntax errors are user input
        return []

    root_boundary = None
    if root:
        from openjarvis.pc_intelligence.graph import identity

        root_boundary = identity.normalize_root(root)
    wanted = {ext.lower() for ext in (extensions or []) if ext}

    results: List[dict] = []
    for hit in hits:
        path = hit.path or ""
        if root_boundary and not (
            path == root_boundary or path.startswith(root_boundary + os.sep)
        ):
            continue
        if wanted and Path(path).suffix.lower() not in wanted:
            continue
        results.append(
            {
                "entity_id": hit.entity_id,
                "path": path,
                "name": hit.name,
                "snippet": hit.snippet,
                "score": hit.rank,
            }
        )
        if len(results) >= limit:
            break
    return results


def recent_files(
    store: GraphStore, *, root: Optional[str] = None, limit: int = 50
) -> List[Entity]:
    return store.list_file_entities(
        order_by="modified_at", descending=True, limit=limit, path_prefix=root
    )


def large_files(
    store: GraphStore,
    *,
    root: Optional[str] = None,
    limit: int = 50,
    min_size: int = 0,
) -> List[Entity]:
    return store.list_file_entities(
        order_by="size_bytes",
        descending=True,
        limit=limit,
        path_prefix=root,
        min_size=min_size,
    )


def directory_children(
    store: GraphStore, path: str, *, limit: int = 200
) -> List[Entity]:
    entity = store.get_entity_by_path(path)
    if entity is None:
        return []
    return store.get_children(entity.entity_id, limit=limit)


def directory_tree(
    store: GraphStore, path: str, *, max_depth: int = 3, limit: int = 500
) -> List[Entity]:
    entity = store.get_entity_by_path(path)
    if entity is None:
        return []
    return store.get_descendants(
        entity.entity_id, max_depth=max_depth, limit=limit
    )


def directory_tree_nodes(
    store: GraphStore, path: str, *, max_depth: int = 3, limit: int = 500
) -> List[tuple[Entity, int]]:
    """Depth-first ``(entity, depth)`` pairs for a compact tree rendering."""
    root = store.get_entity_by_path(path)
    if root is None:
        return []
    nodes: List[tuple[Entity, int]] = []
    stack: List[tuple[str, int]] = [(root.entity_id, 0)]
    while stack and len(nodes) < limit:
        parent_id, depth = stack.pop()
        if depth >= max_depth:
            continue
        children = store.get_children(parent_id, limit=max(1, limit))
        for child in reversed(children):
            if len(nodes) >= limit:
                break
            nodes.append((child, depth + 1))
            if child.entity_type == "directory":
                stack.append((child.entity_id, depth + 1))
    return nodes


def file_metadata(store: GraphStore, path: str) -> Optional[dict]:
    entity = store.get_entity_by_path(path)
    if entity is None:
        return None
    metadata: Optional[FileMetadata] = store.get_file_metadata(entity.entity_id)
    data = entity_dict(store, entity)
    if metadata is not None:
        data.update(
            {
                "created_at": metadata.created_at,
                "accessed_at": metadata.accessed_at,
                "mime": metadata.mime,
                "content_hash": metadata.content_hash,
                "access_status": metadata.access_status,
            }
        )
    return data


def statistics(store: GraphStore) -> dict:
    return store.get_graph_statistics()


__all__ = [
    "directory_children",
    "directory_tree",
    "directory_tree_nodes",
    "entity_dict",
    "file_metadata",
    "find_entities",
    "graph_db_path",
    "large_files",
    "open_graph_store",
    "recent_files",
    "search_content",
    "statistics",
]
