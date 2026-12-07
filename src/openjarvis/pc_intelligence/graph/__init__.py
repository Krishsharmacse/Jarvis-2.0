"""PC knowledge graph package.

Public surface:

- ``GraphStore`` — typed CRUD and bounded traversal over one SQLite database.
- ``schema`` — DDL, migrations, integrity checks.
- ``identity`` — deterministic entity IDs and path canonicalisation.
- ``models`` — value objects (``Entity``, ``Relationship``, ...).
"""

from __future__ import annotations

from .chunking import TextChunk, chunk_text
from .errors import (
    GraphConflictError,
    GraphCorruptionError,
    GraphDeniedError,
    GraphError,
    GraphNotFoundError,
    GraphSchemaError,
    GraphVersionError,
    NoApprovedRootsError,
    ScanInProgressError,
)
from .models import (
    ACCESS_STATUSES,
    ENTITY_TYPES,
    EXTRACTION_STATUSES,
    INDEX_STATUSES,
    RELATION_TYPES,
    Chunk,
    Entity,
    FileMetadata,
    GraphResult,
    Relationship,
    SearchHit,
    Symbol,
)
from .roots import RootSet, resolve_roots
from .store import GraphStore, default_db_path

__all__ = [
    # errors
    "GraphError",
    "GraphSchemaError",
    "GraphVersionError",
    "GraphCorruptionError",
    "GraphConflictError",
    "GraphNotFoundError",
    "GraphDeniedError",
    "ScanInProgressError",
    "NoApprovedRootsError",
    # models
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
    # chunking
    "TextChunk",
    "chunk_text",
    # roots
    "RootSet",
    "resolve_roots",
    # store
    "GraphStore",
    "default_db_path",
]
