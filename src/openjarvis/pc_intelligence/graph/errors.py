"""Typed errors for the PC knowledge graph.

All failures are explicit. The store never silently recreates or truncates a
database, and callers can distinguish "schema is newer than the code" from
"database is corrupt".
"""

from __future__ import annotations


class GraphError(Exception):
    """Base class for every graph-layer failure."""


class GraphSchemaError(GraphError):
    """The on-disk schema cannot be created, migrated, or verified."""


class GraphVersionError(GraphSchemaError):
    """The database schema version is newer than this code understands."""


class GraphCorruptionError(GraphError):
    """SQLite reported corruption or a failed integrity check."""


class GraphConflictError(GraphError):
    """A write would violate a natural-key uniqueness constraint."""


class GraphNotFoundError(GraphError):
    """The requested entity or relationship does not exist."""


class GraphDeniedError(GraphError):
    """The operation was refused by policy."""


class ScanInProgressError(GraphError):
    """Another scan holds the single-writer scan lock."""


class NoApprovedRootsError(GraphError):
    """No directory passed the approved-root resolution, so nothing was scanned."""


__all__ = [
    "GraphError",
    "GraphSchemaError",
    "GraphVersionError",
    "GraphCorruptionError",
    "GraphConflictError",
    "GraphNotFoundError",
    "GraphDeniedError",
    "ScanInProgressError",
    "NoApprovedRootsError",
]
