"""Dataclasses for the PC knowledge graph.

These are plain value objects. Persistence and traversal live in
``GraphStore``; schema management lives in ``schema``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

JsonDict = Dict[str, Any]

#: Entity types the store accepts. Open-ended at the SQL level, validated here.
ENTITY_TYPES = frozenset(
    {
        "drive",
        "directory",
        "file",
        "project",
        "module",
        "class",
        "function",
        "method",
        "package",
        "document",
        "api",
        "database",
        "config",
        "service",
        "concept",
    }
)

#: Relationship vocabulary (see GRAPH_DATABASE_SCHEMA.md §4).
RELATION_TYPES = frozenset(
    {
        "CONTAINS",
        "BELONGS_TO",
        "IMPORTS",
        "CALLS",
        "DEFINES",
        "DEPENDS_ON",
        "REFERENCES",
        "USES",
        "CONNECTS_TO",
        "MENTIONS",
        "DOCUMENTS",
        "CONFIGURES",
    }
)

INDEX_STATUSES = frozenset(
    {"pending", "metadata", "content", "embedded", "error", "denied", "missing"}
)
ACCESS_STATUSES = frozenset({"ok", "denied", "missing", "unreadable"})
EXTRACTION_STATUSES = frozenset({"none", "ok", "unsupported", "error", "denied"})


def _now() -> float:
    return time.time()


@dataclass(slots=True)
class Entity:
    """A node in the graph."""

    entity_id: str
    entity_type: str
    name: str
    properties: JsonDict = field(default_factory=dict)
    created_at: float = field(default_factory=_now)
    updated_at: float = field(default_factory=_now)
    namespace: str = "pc"
    parent_id: Optional[str] = None
    canonical_path: Optional[str] = None
    path_hash: Optional[str] = None

    def __post_init__(self) -> None:
        # The model accepts legacy types so agent-memory rows remain readable.
        # GraphStore rejects unknown types for new ``pc``-namespace writes.
        if not self.entity_type:
            raise ValueError("entity_type must not be empty")
        if not self.entity_id:
            raise ValueError("entity_id must not be empty")
        if not self.name:
            raise ValueError("name must not be empty")

    @property
    def display_path(self) -> Optional[str]:
        """Absolute path with the user's original casing, if known."""
        return self.properties.get("display_path") or self.canonical_path


@dataclass(slots=True)
class Relationship:
    """An edge between two entities, with provenance."""

    source_id: str
    target_id: str
    relation_type: str
    weight: float = 1.0
    properties: JsonDict = field(default_factory=dict)
    created_at: float = field(default_factory=_now)
    source_entity_id: Optional[str] = None
    line: Optional[int] = None
    method: Optional[str] = None
    confidence: float = 1.0
    extracted_at: Optional[float] = None

    def __post_init__(self) -> None:
        self.relation_type = (self.relation_type or "").upper()
        if not self.relation_type:
            raise ValueError("relation_type must not be empty")
        if not self.source_id or not self.target_id:
            raise ValueError("relationship endpoints must not be empty")
        if self.source_id == self.target_id:
            raise ValueError("self-referential relationships are not allowed")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        if self.extracted_at is None:
            self.extracted_at = self.created_at


@dataclass(slots=True)
class FileMetadata:
    """Size, timestamps, hashes and indexing state for a file/directory."""

    entity_id: str
    size_bytes: Optional[int] = None
    ext: Optional[str] = None
    mime: Optional[str] = None
    created_at: Optional[float] = None
    modified_at: Optional[float] = None
    accessed_at: Optional[float] = None
    content_hash: Optional[str] = None
    hash_algo: str = "sha256"
    index_status: str = "pending"
    access_status: str = "ok"
    extraction_status: str = "none"
    last_scanned: Optional[float] = None
    last_indexed: Optional[float] = None

    def __post_init__(self) -> None:
        if self.index_status not in INDEX_STATUSES:
            raise ValueError(f"unknown index_status: {self.index_status!r}")
        if self.access_status not in ACCESS_STATUSES:
            raise ValueError(f"unknown access_status: {self.access_status!r}")
        if self.extraction_status not in EXTRACTION_STATUSES:
            raise ValueError(
                f"unknown extraction_status: {self.extraction_status!r}"
            )


@dataclass(slots=True)
class Chunk:
    """A piece of extracted text belonging to a file entity."""

    entity_id: str
    chunk_index: int
    text: str
    start_char: Optional[int] = None
    end_char: Optional[int] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    token_count: Optional[int] = None
    content_hash: Optional[str] = None
    id: Optional[int] = None


@dataclass(slots=True)
class Symbol:
    """A class/function/method/API defined by a file."""

    entity_id: str
    symbol_type: str
    name: str
    qualified_name: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    signature: Optional[str] = None
    language: Optional[str] = None
    id: Optional[int] = None


@dataclass(slots=True)
class GraphResult:
    """Result of a bounded graph traversal."""

    entities: List[Entity] = field(default_factory=list)
    relationships: List[Relationship] = field(default_factory=list)
    depths: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False

    def by_id(self, entity_id: str) -> Optional[Entity]:
        for entity in self.entities:
            if entity.entity_id == entity_id:
                return entity
        return None


@dataclass(slots=True)
class SearchHit:
    """A full-text search hit."""

    chunk_id: int
    entity_id: str
    path: Optional[str]
    name: str
    snippet: str
    rank: float


__all__ = [
    "ENTITY_TYPES",
    "RELATION_TYPES",
    "INDEX_STATUSES",
    "ACCESS_STATUSES",
    "EXTRACTION_STATUSES",
    "Entity",
    "Relationship",
    "FileMetadata",
    "Chunk",
    "Symbol",
    "GraphResult",
    "SearchHit",
]
