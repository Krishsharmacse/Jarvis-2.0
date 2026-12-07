"""Helpers shared by PC Intelligence graph tests."""

from __future__ import annotations

from pathlib import Path

from openjarvis.pc_intelligence.graph import GraphStore, identity
from openjarvis.pc_intelligence.graph.models import Entity


def add_entity(
    store: GraphStore,
    entity_id: str,
    *,
    entity_type: str = "file",
    name: str | None = None,
    path: str | Path | None = None,
    parent_id: str | None = None,
    namespace: str = "pc",
) -> Entity:
    canonical = identity.canonical_path(path) if path is not None else None
    display = identity.display_path(path) if path is not None else None
    entity = Entity(
        entity_id=entity_id,
        entity_type=entity_type,
        name=name or entity_id,
        namespace=namespace,
        parent_id=parent_id,
        canonical_path=canonical,
        path_hash=identity.path_hash(path) if path is not None else None,
        properties={"display_path": display} if display else {},
    )
    store.upsert_entity(entity)
    return entity


def add_edge(
    store: GraphStore,
    source_id: str,
    target_id: str,
    relation_type: str = "IMPORTS",
    **kwargs,
) -> None:
    from openjarvis.pc_intelligence.graph.models import Relationship

    store.upsert_relationship(
        Relationship(
            source_id=source_id,
            target_id=target_id,
            relation_type=relation_type,
            **kwargs,
        )
    )
