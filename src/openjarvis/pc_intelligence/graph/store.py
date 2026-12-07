"""Typed access to the PC knowledge graph.

``GraphStore`` owns one SQLite connection. All writes are transactional; all
traversals are bounded by depth and row limits. There is deliberately no
generic SQL entry point.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence

from . import identity, schema
from .errors import (
    GraphConflictError,
    GraphNotFoundError,
    GraphSchemaError,
)
from .models import (
    ENTITY_TYPES,
    RELATION_TYPES,
    Chunk,
    Entity,
    FileMetadata,
    GraphResult,
    Relationship,
    SearchHit,
    Symbol,
)

_DEPENDENCY_TYPES = ("IMPORTS", "DEPENDS_ON", "CALLS")


def default_db_path() -> Path:
    """Resolve the graph database path lazily.

    Importing ``DEFAULT_CONFIG_DIR`` at module import time would bind the real
    home directory before tests can redirect ``OPENJARVIS_HOME``.
    """
    from openjarvis.core.config import DEFAULT_CONFIG_DIR

    return Path(DEFAULT_CONFIG_DIR) / "knowledge_graph.db"


def _json_dump(value: Any) -> str:
    return json.dumps(value or {}, ensure_ascii=False, sort_keys=True)


def _json_load(value: Optional[str]) -> Dict[str, Any]:
    if not value:
        return {}
    try:
        loaded = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _placeholders(count: int) -> str:
    return ",".join("?" for _ in range(count))


def _fts_query(query: str) -> str:
    """Turn free text into a safe FTS5 MATCH expression.

    Existing operators/quotes are preserved; plain words are AND-ed as quoted
    tokens so ``C++`` or ``auth.ts`` cannot be parsed as syntax.
    """
    query = query.strip()
    if not query:
        raise ValueError("empty search query")
    if any(token in query for token in ('"', "*", " OR ", " AND ", " NOT ", "NEAR")):
        return query
    tokens = [t for t in re.split(r"\s+", query) if t]
    quoted = []
    for token in tokens:
        escaped = token.replace('"', '""')
        quoted.append(f'"{escaped}"')
    return " AND ".join(quoted)


class GraphStore:
    """SQLite-backed knowledge graph with typed operations."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        namespace: str = "pc",
        migrate: bool = True,
        readonly: bool = False,
        backup_dir: str | Path | None = None,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.namespace = namespace
        self.readonly = readonly
        self._lock = threading.RLock()
        self._conn = schema.connect(self.db_path, readonly=readonly)

        if readonly:
            version = schema.schema_version(self._conn)
            if version != schema.SCHEMA_VERSION:
                raise GraphSchemaError(
                    f"read-only open expected schema {schema.SCHEMA_VERSION}, "
                    f"found {version}"
                )
        elif migrate:
            schema.ensure_schema(
                self._conn,
                db_path=self.db_path,
                backup_dir=backup_dir,
            )

    # -- lifecycle ---------------------------------------------------------

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        with self._lock:
            try:
                schema.checkpoint(self._conn)
            finally:
                self._conn.close()

    def __enter__(self) -> "GraphStore":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._conn.in_transaction:
                yield self._conn
                return
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _read(self, sql: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, tuple(params)).fetchall())

    def _read_one(self, sql: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        rows = self._read(sql, params)
        return rows[0] if rows else None

    # -- entity CRUD -------------------------------------------------------

    def upsert_entity(self, entity: Entity) -> str:
        if entity.namespace == "pc" and entity.entity_type not in ENTITY_TYPES:
            raise ValueError(f"unknown entity_type: {entity.entity_type!r}")

        now = time.time()
        created = entity.created_at or now
        updated = entity.updated_at or now
        props = dict(entity.properties)
        if entity.canonical_path and "display_path" not in props:
            props["display_path"] = entity.display_path

        with self._tx() as conn:
            existing = None
            if entity.canonical_path:
                existing = conn.execute(
                    "SELECT entity_id FROM entities "
                    "WHERE namespace = ? AND canonical_path = ?",
                    (entity.namespace, entity.canonical_path),
                ).fetchone()
            if existing is not None and existing["entity_id"] != entity.entity_id:
                raise GraphConflictError(
                    "canonical path already belongs to "
                    f"{existing['entity_id']}: {entity.canonical_path}"
                )
            try:
                conn.execute(
                    """
                    INSERT INTO entities (
                      entity_id, entity_type, name, properties, created_at,
                      updated_at, namespace, parent_id, canonical_path, path_hash
                    ) VALUES (?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(entity_id) DO UPDATE SET
                      entity_type    = excluded.entity_type,
                      name           = excluded.name,
                      properties     = excluded.properties,
                      updated_at     = excluded.updated_at,
                      parent_id      = excluded.parent_id,
                      canonical_path = excluded.canonical_path,
                      path_hash      = excluded.path_hash
                    """,
                    (
                        entity.entity_id,
                        entity.entity_type,
                        entity.name,
                        _json_dump(props),
                        created,
                        updated,
                        entity.namespace,
                        entity.parent_id,
                        entity.canonical_path,
                        entity.path_hash,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise GraphConflictError(str(exc)) from exc
        return entity.entity_id

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        row = self._read_one(
            "SELECT * FROM entities WHERE entity_id = ?", (entity_id,)
        )
        return self._row_to_entity(row) if row else None

    def get_entity_by_path(
        self, path: str | Path, *, namespace: Optional[str] = None
    ) -> Optional[Entity]:
        canonical = identity.canonical_path(path)
        row = self._read_one(
            "SELECT * FROM entities WHERE namespace = ? AND canonical_path = ?",
            (namespace or self.namespace, canonical),
        )
        return self._row_to_entity(row) if row else None

    def find_entities(
        self,
        *,
        name_contains: Optional[str] = None,
        entity_type: Optional[str] = None,
        path_prefix: Optional[str] = None,
        namespace: Optional[str] = None,
        limit: int = 50,
    ) -> List[Entity]:
        clauses = ["namespace = ?"]
        params: List[Any] = [namespace or self.namespace]
        if name_contains:
            clauses.append("name LIKE ?")
            params.append(f"%{name_contains}%")
        if entity_type:
            clauses.append("entity_type = ?")
            params.append(entity_type)
        if path_prefix:
            clauses.append("canonical_path LIKE ?")
            params.append(identity.canonical_path(path_prefix) + "%")
        params.append(max(1, limit))
        sql = (
            "SELECT * FROM entities WHERE "
            + " AND ".join(clauses)
            + " ORDER BY name LIMIT ?"
        )
        return [self._row_to_entity(row) for row in self._read(sql, params)]

    def delete_entity(self, entity_id: str, *, cascade: bool = True) -> bool:
        with self._tx() as conn:
            if not cascade:
                children = conn.execute(
                    "SELECT COUNT(*) FROM entities WHERE parent_id = ?",
                    (entity_id,),
                ).fetchone()[0]
                edges = conn.execute(
                    "SELECT COUNT(*) FROM relations "
                    "WHERE source_id = ? OR target_id = ?",
                    (entity_id, entity_id),
                ).fetchone()[0]
                if children or edges:
                    raise GraphConflictError(
                        f"entity {entity_id} has {children} children and "
                        f"{edges} edges; pass cascade=True"
                    )
            cursor = conn.execute(
                "DELETE FROM entities WHERE entity_id = ?", (entity_id,)
            )
            return cursor.rowcount > 0

    def delete_subtree(self, entity_id: str) -> int:
        ids = [row["entity_id"] for row in self._descendant_rows(entity_id)]
        if not ids:
            return 0
        with self._tx() as conn:
            conn.execute(
                f"DELETE FROM entities WHERE entity_id IN ({_placeholders(len(ids))})",
                tuple(ids),
            )
        return len(ids)

    def rename_entity(
        self,
        entity_id: str,
        new_path: str | Path,
        *,
        cascade_children: bool = True,
    ) -> Entity:
        entity = self.get_entity(entity_id)
        if entity is None:
            raise GraphNotFoundError(entity_id)

        old_canonical = entity.canonical_path
        new_canonical = identity.canonical_path(new_path)
        new_display = identity.display_path(new_path)

        with self._tx() as conn:
            props = dict(entity.properties)
            props["display_path"] = new_display
            conn.execute(
                "UPDATE entities SET canonical_path = ?, path_hash = ?, "
                "properties = ?, updated_at = ? WHERE entity_id = ?",
                (
                    new_canonical,
                    identity.path_hash(new_path),
                    _json_dump(props),
                    time.time(),
                    entity_id,
                ),
            )

            if cascade_children and old_canonical:
                prefix = old_canonical + os.sep
                rows = self._descendant_rows(entity_id)
                for row in rows:
                    child_path = row["canonical_path"]
                    if not child_path or not child_path.startswith(prefix):
                        continue
                    suffix = child_path[len(old_canonical):]
                    updated_canonical = new_canonical + suffix
                    child_props = _json_load(row["properties"])
                    child_props["display_path"] = new_display + suffix
                    conn.execute(
                        "UPDATE entities SET canonical_path = ?, path_hash = ?, "
                        "properties = ?, updated_at = ? WHERE entity_id = ?",
                        (
                            updated_canonical,
                            hashlib.sha1(
                                updated_canonical.encode("utf-8")
                            ).hexdigest(),
                            _json_dump(child_props),
                            time.time(),
                            row["entity_id"],
                        ),
                    )

        renamed = self.get_entity(entity_id)
        if renamed is None:  # pragma: no cover - defensive
            raise GraphNotFoundError(entity_id)
        return renamed

    def get_children(self, entity_id: str, *, limit: int = 200) -> List[Entity]:
        rows = self._read(
            "SELECT * FROM entities WHERE parent_id = ? ORDER BY name LIMIT ?",
            (entity_id, max(1, limit)),
        )
        return [self._row_to_entity(row) for row in rows]

    def get_descendants(
        self, entity_id: str, *, max_depth: int = 3, limit: int = 500
    ) -> List[Entity]:
        """Contained entities below *entity_id*, bounded by depth and count."""
        rows = self._descendant_rows(entity_id, max_depth=max_depth, limit=limit)
        ids = [row["entity_id"] for row in rows]
        return self._entities_by_ids(ids)

    def list_file_entities(
        self,
        *,
        order_by: str = "modified_at",
        descending: bool = True,
        limit: int = 100,
        path_prefix: Optional[str] = None,
        min_size: int = 0,
    ) -> List[Entity]:
        """Files ordered by metadata, without walking the filesystem."""
        column = {
            "modified_at": "m.modified_at",
            "created_at": "m.created_at",
            "accessed_at": "m.accessed_at",
            "size_bytes": "m.size_bytes",
            "name": "e.name",
        }.get(order_by)
        if column is None:
            raise ValueError(f"invalid order_by: {order_by!r}")
        direction = "DESC" if descending else "ASC"
        clauses = ["e.entity_type = 'file'", "m.size_bytes >= ?"]
        params: List[Any] = [max(0, int(min_size))]
        if path_prefix:
            clauses.append("(e.canonical_path = ? OR e.canonical_path LIKE ?)")
            boundary = identity.normalize_root(path_prefix)
            params.extend([boundary, boundary + os.sep + "%"])
        params.append(max(1, limit))
        rows = self._read(
            "SELECT e.* FROM entities e "
            "JOIN file_metadata m ON m.entity_id = e.entity_id "
            "WHERE " + " AND ".join(clauses) + f" ORDER BY {column} {direction} "
            "LIMIT ?",
            params,
        )
        return [self._row_to_entity(row) for row in rows]

    def duplicate_file_groups(self, *, limit: int = 20) -> List[dict]:
        rows = self._read(
            "SELECT m.content_hash, COUNT(*) AS count, "
            "SUM(m.size_bytes) AS total_bytes "
            "FROM file_metadata m "
            "WHERE m.content_hash IS NOT NULL AND m.content_hash != '' "
            "GROUP BY m.content_hash HAVING COUNT(*) > 1 "
            "ORDER BY total_bytes DESC LIMIT ?",
            (max(1, limit),),
        )
        groups: List[dict] = []
        for row in rows:
            members = self._read(
                "SELECT e.entity_id, e.name, e.canonical_path, m.size_bytes "
                "FROM file_metadata m JOIN entities e ON e.entity_id = m.entity_id "
                "WHERE m.content_hash = ? ORDER BY e.canonical_path",
                (row["content_hash"],),
            )
            groups.append(
                {
                    "content_hash": row["content_hash"],
                    "count": int(row["count"]),
                    "total_bytes": int(row["total_bytes"] or 0),
                    "files": [dict(member) for member in members],
                }
            )
        return groups

    def get_parent(self, entity_id: str) -> Optional[Entity]:
        row = self._read_one(
            "SELECT p.* FROM entities p "
            "JOIN entities c ON c.parent_id = p.entity_id WHERE c.entity_id = ?",
            (entity_id,),
        )
        return self._row_to_entity(row) if row else None

    # -- relationships -----------------------------------------------------

    def upsert_relationship(self, relationship: Relationship) -> None:
        relation_type = relationship.relation_type.upper()
        if (
            self.namespace == "pc"
            and relation_type not in RELATION_TYPES
        ):
            raise ValueError(f"unknown relation_type: {relation_type!r}")

        now = time.time()
        with self._tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO relations (
                      source_id, target_id, relation_type, weight, properties,
                      created_at, source_entity_id, line, method, confidence,
                      extracted_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(source_id, target_id, relation_type) DO UPDATE SET
                      weight           = excluded.weight,
                      properties       = excluded.properties,
                      source_entity_id = excluded.source_entity_id,
                      line             = excluded.line,
                      method           = excluded.method,
                      confidence       = excluded.confidence,
                      extracted_at     = excluded.extracted_at
                    """,
                    (
                        relationship.source_id,
                        relationship.target_id,
                        relation_type,
                        relationship.weight,
                        _json_dump(relationship.properties),
                        relationship.created_at or now,
                        relationship.source_entity_id,
                        relationship.line,
                        relationship.method,
                        relationship.confidence,
                        relationship.extracted_at or now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise GraphConflictError(str(exc)) from exc

    def get_relationship(
        self, source_id: str, target_id: str, relation_type: str
    ) -> Optional[Relationship]:
        row = self._read_one(
            "SELECT * FROM relations WHERE source_id = ? AND target_id = ? "
            "AND relation_type = ?",
            (source_id, target_id, relation_type.upper()),
        )
        return self._row_to_relationship(row) if row else None

    def get_related_entities(
        self,
        entity_id: str,
        *,
        relation_types: Optional[Iterable[str]] = None,
        direction: str = "both",
        limit: int = 50,
    ) -> List[Entity]:
        rows = self._related_rows(
            entity_id, relation_types=relation_types, direction=direction, limit=limit
        )
        seen: set[str] = set()
        entities: List[Entity] = []
        for row in rows:
            other = (
                row["target_id"]
                if row["source_id"] == entity_id
                else row["source_id"]
            )
            if other in seen:
                continue
            seen.add(other)
            entity = self.get_entity(other)
            if entity is not None:
                entities.append(entity)
        return entities

    # -- traversal ---------------------------------------------------------

    def traverse_graph(
        self,
        entity_id: str,
        *,
        max_depth: int = 2,
        relation_types: Optional[Iterable[str]] = None,
        direction: str = "out",
        limit: int = 100,
    ) -> GraphResult:
        if max_depth < 0:
            raise ValueError("max_depth must be >= 0")
        if direction not in ("out", "in", "both"):
            raise ValueError(f"invalid direction: {direction!r}")

        types = tuple(t.upper() for t in relation_types) if relation_types else None
        directions = ("out", "in") if direction == "both" else (direction,)

        depths: Dict[str, int] = {}
        for one in directions:
            for row in self._traverse_rows(
                entity_id,
                max_depth=max_depth,
                relation_types=types,
                direction=one,
                limit=limit + 1,
            ):
                current = depths.get(row["entity_id"])
                if current is None or row["depth"] < current:
                    depths[row["entity_id"]] = row["depth"]

        ordered = sorted(depths.items(), key=lambda item: (item[1], item[0]))
        truncated = len(ordered) > limit
        ordered = ordered[:limit]
        ids = [eid for eid, _ in ordered]

        entities = self._entities_by_ids(ids)
        relationships = self._relations_among(ids, relation_types=types)
        return GraphResult(
            entities=entities,
            relationships=relationships,
            depths={eid: depths[eid] for eid in ids},
            truncated=truncated,
        )

    def get_dependencies(
        self,
        entity_id: str,
        *,
        transitive: bool = False,
        max_depth: int = 3,
        limit: int = 100,
    ) -> List[Entity]:
        if transitive:
            result = self.traverse_graph(
                entity_id,
                max_depth=max_depth,
                relation_types=_DEPENDENCY_TYPES,
                direction="out",
                limit=limit,
            )
            return [e for e in result.entities if e.entity_id != entity_id]
        entities = self.get_related_entities(
            entity_id,
            relation_types=_DEPENDENCY_TYPES,
            direction="out",
            limit=limit,
        )
        return entities

    def get_dependents(
        self,
        entity_id: str,
        *,
        transitive: bool = False,
        max_depth: int = 3,
        limit: int = 100,
    ) -> List[Entity]:
        if transitive:
            result = self.traverse_graph(
                entity_id,
                max_depth=max_depth,
                relation_types=_DEPENDENCY_TYPES,
                direction="in",
                limit=limit,
            )
            return [e for e in result.entities if e.entity_id != entity_id]
        return self.get_related_entities(
            entity_id,
            relation_types=_DEPENDENCY_TYPES,
            direction="in",
            limit=limit,
        )

    def get_project_graph(
        self, project_id: str, *, max_depth: int = 3, limit: int = 500
    ) -> GraphResult:
        rows = self._descendant_rows(
            project_id, max_depth=max_depth, limit=limit + 1
        )
        truncated = len(rows) > limit
        rows = rows[:limit]
        ids = [row["entity_id"] for row in rows]
        depths = {row["entity_id"]: row["depth"] for row in rows}
        entities = self._entities_by_ids(ids)
        relationships = self._relations_among(ids)
        return GraphResult(
            entities=entities,
            relationships=relationships,
            depths=depths,
            truncated=truncated,
        )

    def find_related_files(
        self,
        query: str,
        *,
        entity_id: Optional[str] = None,
        limit: int = 20,
    ) -> List[Entity]:
        results: List[Entity] = []
        seen: set[str] = set()

        if entity_id:
            for neighbour in self.get_related_entities(
                entity_id, direction="both", limit=limit
            ):
                if (
                    neighbour.entity_type in ("file", "document")
                    and neighbour.entity_id not in seen
                ):
                    seen.add(neighbour.entity_id)
                    results.append(neighbour)

        rows = self._read(
            "SELECT * FROM entities WHERE namespace = ? "
            "AND entity_type IN ('file','document') AND name LIKE ? "
            "ORDER BY updated_at DESC LIMIT ?",
            (self.namespace, f"%{query}%", max(1, limit)),
        )
        for row in rows:
            entity = self._row_to_entity(row)
            if entity.entity_id not in seen:
                seen.add(entity.entity_id)
                results.append(entity)
        return results[:limit]

    # -- file metadata -----------------------------------------------------

    def set_file_metadata(self, metadata: FileMetadata) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO file_metadata (
                  entity_id, size_bytes, ext, mime, created_at, modified_at,
                  accessed_at, content_hash, hash_algo, index_status,
                  access_status, extraction_status, last_scanned, last_indexed
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(entity_id) DO UPDATE SET
                  size_bytes        = excluded.size_bytes,
                  ext               = excluded.ext,
                  mime              = excluded.mime,
                  created_at        = excluded.created_at,
                  modified_at       = excluded.modified_at,
                  accessed_at       = excluded.accessed_at,
                  content_hash      = excluded.content_hash,
                  hash_algo         = excluded.hash_algo,
                  index_status      = excluded.index_status,
                  access_status     = excluded.access_status,
                  extraction_status = excluded.extraction_status,
                  last_scanned      = excluded.last_scanned,
                  last_indexed      = excluded.last_indexed
                """,
                (
                    metadata.entity_id,
                    metadata.size_bytes,
                    metadata.ext,
                    metadata.mime,
                    metadata.created_at,
                    metadata.modified_at,
                    metadata.accessed_at,
                    metadata.content_hash,
                    metadata.hash_algo,
                    metadata.index_status,
                    metadata.access_status,
                    metadata.extraction_status,
                    metadata.last_scanned,
                    metadata.last_indexed,
                ),
            )

    def get_file_metadata(self, entity_id: str) -> Optional[FileMetadata]:
        row = self._read_one(
            "SELECT * FROM file_metadata WHERE entity_id = ?", (entity_id,)
        )
        if row is None:
            return None
        return FileMetadata(
            entity_id=row["entity_id"],
            size_bytes=row["size_bytes"],
            ext=row["ext"],
            mime=row["mime"],
            created_at=row["created_at"],
            modified_at=row["modified_at"],
            accessed_at=row["accessed_at"],
            content_hash=row["content_hash"],
            hash_algo=row["hash_algo"],
            index_status=row["index_status"],
            access_status=row["access_status"],
            extraction_status=row["extraction_status"],
            last_scanned=row["last_scanned"],
            last_indexed=row["last_indexed"],
        )

    def find_by_hash(self, content_hash: str, *, limit: int = 100) -> List[Entity]:
        rows = self._read(
            "SELECT e.* FROM entities e JOIN file_metadata m "
            "ON m.entity_id = e.entity_id WHERE m.content_hash = ? LIMIT ?",
            (content_hash, max(1, limit)),
        )
        return [self._row_to_entity(row) for row in rows]

    def get_file_hash(self, entity_id: str) -> Optional[sqlite3.Row]:
        return self._read_one(
            "SELECT * FROM file_hashes WHERE entity_id = ?", (entity_id,)
        )

    def find_by_file_hash(
        self, content_hash: str, *, limit: int = 100
    ) -> List[Entity]:
        rows = self._read(
            "SELECT e.* FROM entities e JOIN file_hashes h "
            "ON h.entity_id = e.entity_id WHERE h.content_hash = ? LIMIT ?",
            (content_hash, max(1, limit)),
        )
        return [self._row_to_entity(row) for row in rows]

    def set_file_hash(
        self,
        entity_id: str,
        *,
        size_bytes: Optional[int] = None,
        mtime: Optional[float] = None,
        quick_hash: Optional[str] = None,
        content_hash: Optional[str] = None,
        hash_algo: str = "sha256",
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO file_hashes (entity_id, size_bytes, mtime, "
                "quick_hash, content_hash, hash_algo, hashed_at) "
                "VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(entity_id) DO UPDATE SET "
                "size_bytes = excluded.size_bytes, mtime = excluded.mtime, "
                "quick_hash = excluded.quick_hash, "
                "content_hash = excluded.content_hash, "
                "hash_algo = excluded.hash_algo, "
                "hashed_at = excluded.hashed_at",
                (
                    entity_id,
                    size_bytes,
                    mtime,
                    quick_hash,
                    content_hash,
                    hash_algo,
                    time.time(),
                ),
            )
            if content_hash is not None:
                # Keep file_metadata.content_hash in sync so duplicate and
                # hash lookups do not have to join file_hashes.
                conn.execute(
                    "UPDATE file_metadata SET content_hash = ?, hash_algo = ? "
                    "WHERE entity_id = ?",
                    (content_hash, hash_algo, entity_id),
                )

    def get_chunk(self, chunk_id: int) -> Optional[Chunk]:
        row = self._read_one(
            "SELECT * FROM document_chunks WHERE id = ?", (chunk_id,)
        )
        return self._row_to_chunk(row) if row else None

    def get_chunk_by_index(
        self, entity_id: str, chunk_index: int
    ) -> Optional[Chunk]:
        row = self._read_one(
            "SELECT * FROM document_chunks WHERE entity_id = ? "
            "AND chunk_index = ?",
            (entity_id, chunk_index),
        )
        return self._row_to_chunk(row) if row else None

    def sync_chunks(
        self, entity_id: str, chunks: Sequence[Chunk | Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Reconcile chunks for one entity, preserving unchanged rows.

        Chunk identity is ``(entity_id, chunk_index)`` plus the text hash. An
        unchanged chunk keeps its row id (and therefore any embedding); a
        changed chunk keeps its index but loses its embedding so it is
        re-embedded on the next pass.
        """
        normalised = [self._coerce_chunk(entity_id, chunk) for chunk in chunks]
        incoming: Dict[int, Chunk] = {
            chunk.chunk_index: chunk for chunk in normalised
        }
        rows = self._read(
            "SELECT id, chunk_index, text, content_hash FROM document_chunks "
            "WHERE entity_id = ?",
            (entity_id,),
        )
        existing = {int(row["chunk_index"]): row for row in rows}

        added = updated = unchanged = removed = 0
        changed_chunk_ids: List[int] = []

        with self._tx() as conn:
            for index, chunk in incoming.items():
                digest = chunk.content_hash or hashlib.sha1(
                    chunk.text.encode("utf-8")
                ).hexdigest()
                row = existing.get(index)
                if row is not None and row["content_hash"] == digest:
                    unchanged += 1
                    continue
                if row is not None:
                    conn.execute(
                        "DELETE FROM entity_embeddings WHERE chunk_id = ?",
                        (row["id"],),
                    )
                    conn.execute(
                        "UPDATE document_chunks SET text = ?, start_char = ?, "
                        "end_char = ?, start_line = ?, end_line = ?, "
                        "token_count = ?, content_hash = ? WHERE id = ?",
                        (
                            chunk.text,
                            chunk.start_char,
                            chunk.end_char,
                            chunk.start_line,
                            chunk.end_line,
                            chunk.token_count,
                            digest,
                            row["id"],
                        ),
                    )
                    updated += 1
                    changed_chunk_ids.append(int(row["id"]))
                else:
                    cursor = conn.execute(
                        "INSERT INTO document_chunks ("
                        "entity_id, chunk_index, text, start_char, end_char, "
                        "start_line, end_line, token_count, content_hash"
                        ") VALUES (?,?,?,?,?,?,?,?,?)",
                        (
                            entity_id,
                            index,
                            chunk.text,
                            chunk.start_char,
                            chunk.end_char,
                            chunk.start_line,
                            chunk.end_line,
                            chunk.token_count,
                            digest,
                        ),
                    )
                    added += 1
                    changed_chunk_ids.append(int(cursor.lastrowid))

            for index, row in existing.items():
                if index not in incoming:
                    conn.execute(
                        "DELETE FROM entity_embeddings WHERE chunk_id = ?",
                        (row["id"],),
                    )
                    conn.execute(
                        "DELETE FROM document_chunks WHERE id = ?", (row["id"],)
                    )
                    removed += 1

            conn.execute(
                "UPDATE file_metadata SET index_status = 'content', "
                "last_indexed = ? WHERE entity_id = ?",
                (time.time(), entity_id),
            )

        return {
            "added": added,
            "updated": updated,
            "unchanged": unchanged,
            "removed": removed,
            "changed_chunk_ids": changed_chunk_ids,
        }

    def get_embedding_by_vector_id(self, vector_id: int) -> Optional[sqlite3.Row]:
        return self._read_one(
            "SELECT * FROM entity_embeddings WHERE vector_id = ?", (vector_id,)
        )

    def get_embedding_for_chunk(
        self, chunk_id: int, model: str
    ) -> Optional[sqlite3.Row]:
        return self._read_one(
            "SELECT * FROM entity_embeddings WHERE chunk_id = ? AND model = ?",
            (chunk_id, model),
        )

    def get_embeddings_for_entity(
        self, entity_id: str, *, model: Optional[str] = None
    ) -> List[sqlite3.Row]:
        if model is None:
            return self._read(
                "SELECT * FROM entity_embeddings WHERE entity_id = ? "
                "ORDER BY id",
                (entity_id,),
            )
        return self._read(
            "SELECT * FROM entity_embeddings WHERE entity_id = ? AND model = ? "
            "ORDER BY id",
            (entity_id, model),
        )

    def get_pending_embedding_rows(self, *, limit: int = 1000) -> List[sqlite3.Row]:
        return self._read(
            "SELECT * FROM entity_embeddings WHERE vector_id = -1 "
            "ORDER BY id LIMIT ?",
            (max(1, limit),),
        )

    def delete_embeddings_for_entity(self, entity_id: str) -> int:
        with self._tx() as conn:
            cursor = conn.execute(
                "DELETE FROM entity_embeddings WHERE entity_id = ?",
                (entity_id,),
            )
        return int(cursor.rowcount or 0)

    def mark_scanned(self, entity_id: str, *, when: Optional[float] = None) -> None:
        """Record that a scan saw this file, even if it was unchanged."""
        with self._tx() as conn:
            conn.execute(
                "UPDATE file_metadata SET last_scanned = ? WHERE entity_id = ?",
                (when or time.time(), entity_id),
            )

    def missing_candidates(
        self, root: str, *, scanned_before: float, limit: int = 10_000
    ) -> List[Entity]:
        """Files under *root* that the latest scan did not visit."""
        boundary = identity.normalize_root(root)
        rows = self._read(
            "SELECT e.* FROM entities e "
            "JOIN file_metadata m ON m.entity_id = e.entity_id "
            "WHERE e.entity_type = 'file' "
            "AND (e.canonical_path = ? OR e.canonical_path LIKE ?) "
            "AND m.index_status != 'missing' "
            "AND (m.last_scanned IS NULL OR m.last_scanned < ?) "
            "ORDER BY e.entity_id LIMIT ?",
            (boundary, boundary + os.sep + "%", scanned_before, max(1, limit)),
        )
        return [self._row_to_entity(row) for row in rows]

    def mark_missing(self, root: str, *, scanned_before: float) -> List[str]:
        """Mark files under *root* that this scan did not see as missing.

        Their chunks and embeddings are removed immediately so full-text and
        vector search stop returning deleted content.
        """
        boundary = identity.normalize_root(root)
        rows = self._read(
            "SELECT e.entity_id FROM entities e "
            "JOIN file_metadata m ON m.entity_id = e.entity_id "
            "WHERE e.entity_type = 'file' "
            "AND (e.canonical_path = ? OR e.canonical_path LIKE ?) "
            "AND m.index_status != 'missing' "
            "AND (m.last_scanned IS NULL OR m.last_scanned < ?)",
            (boundary, boundary + os.sep + "%", scanned_before),
        )
        ids = [row["entity_id"] for row in rows]
        if not ids:
            return []
        with self._tx() as conn:
            for entity_id in ids:
                conn.execute(
                    "DELETE FROM entity_embeddings WHERE entity_id = ?",
                    (entity_id,),
                )
                conn.execute(
                    "DELETE FROM document_chunks WHERE entity_id = ?",
                    (entity_id,),
                )
                conn.execute(
                    "UPDATE file_metadata SET index_status = 'missing', "
                    "access_status = 'missing', last_indexed = NULL "
                    "WHERE entity_id = ?",
                    (entity_id,),
                )
        return ids

    # -- chunks and full-text ---------------------------------------------

    def replace_chunks(
        self, entity_id: str, chunks: Sequence[Chunk | Dict[str, Any]]
    ) -> int:
        normalised = [self._coerce_chunk(entity_id, chunk) for chunk in chunks]
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM document_chunks WHERE entity_id = ?", (entity_id,)
            )
            for chunk in normalised:
                content_hash = chunk.content_hash or hashlib.sha1(
                    chunk.text.encode("utf-8")
                ).hexdigest()
                conn.execute(
                    "INSERT INTO document_chunks ("
                    "entity_id, chunk_index, text, start_char, end_char, "
                    "start_line, end_line, token_count, content_hash"
                    ") VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        entity_id,
                        chunk.chunk_index,
                        chunk.text,
                        chunk.start_char,
                        chunk.end_char,
                        chunk.start_line,
                        chunk.end_line,
                        chunk.token_count,
                        content_hash,
                    ),
                )
            conn.execute(
                "UPDATE file_metadata SET index_status = 'content', "
                "last_indexed = ? WHERE entity_id = ?",
                (time.time(), entity_id),
            )
        return len(normalised)

    def get_chunks(self, entity_id: str, *, limit: int = 1000) -> List[Chunk]:
        rows = self._read(
            "SELECT * FROM document_chunks WHERE entity_id = ? "
            "ORDER BY chunk_index LIMIT ?",
            (entity_id, max(1, limit)),
        )
        return [
            Chunk(
                id=row["id"],
                entity_id=row["entity_id"],
                chunk_index=row["chunk_index"],
                text=row["text"],
                start_char=row["start_char"],
                end_char=row["end_char"],
                start_line=row["start_line"],
                end_line=row["end_line"],
                token_count=row["token_count"],
                content_hash=row["content_hash"],
            )
            for row in rows
        ]

    def search_fts(self, query: str, *, limit: int = 20) -> List[SearchHit]:
        match = _fts_query(query)
        rows = self._read(
            """
            SELECT c.id AS chunk_id, c.entity_id, e.canonical_path, e.name,
                   snippet(content_fts, 0, '[', ']', '...', 12) AS snippet,
                   bm25(content_fts) AS rank
            FROM content_fts
            JOIN document_chunks c ON c.id = content_fts.rowid
            JOIN entities e ON e.entity_id = c.entity_id
            WHERE content_fts MATCH ?
            ORDER BY rank
            LIMIT ?
            """,
            (match, max(1, limit)),
        )
        return [
            SearchHit(
                chunk_id=row["chunk_id"],
                entity_id=row["entity_id"],
                path=row["canonical_path"],
                name=row["name"],
                snippet=row["snippet"],
                rank=-float(row["rank"]),
            )
            for row in rows
        ]

    # -- symbols -----------------------------------------------------------

    def upsert_symbol(self, symbol: Symbol) -> int:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT id FROM code_symbols WHERE entity_id = ? "
                "AND COALESCE(qualified_name, name) = COALESCE(?, name) "
                "AND COALESCE(start_line, -1) = COALESCE(?, -1)",
                (symbol.entity_id, symbol.qualified_name, symbol.start_line),
            ).fetchone()
            if row is not None:
                conn.execute(
                    "UPDATE code_symbols SET symbol_type = ?, name = ?, "
                    "qualified_name = ?, start_line = ?, end_line = ?, "
                    "signature = ?, language = ? WHERE id = ?",
                    (
                        symbol.symbol_type,
                        symbol.name,
                        symbol.qualified_name,
                        symbol.start_line,
                        symbol.end_line,
                        symbol.signature,
                        symbol.language,
                        row["id"],
                    ),
                )
                return int(row["id"])
            cursor = conn.execute(
                "INSERT INTO code_symbols (entity_id, symbol_type, name, "
                "qualified_name, start_line, end_line, signature, language) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    symbol.entity_id,
                    symbol.symbol_type,
                    symbol.name,
                    symbol.qualified_name,
                    symbol.start_line,
                    symbol.end_line,
                    symbol.signature,
                    symbol.language,
                ),
            )
            return int(cursor.lastrowid)

    def get_symbols(self, entity_id: str, *, limit: int = 1000) -> List[Symbol]:
        rows = self._read(
            "SELECT * FROM code_symbols WHERE entity_id = ? "
            "ORDER BY start_line, name LIMIT ?",
            (entity_id, max(1, limit)),
        )
        return [
            Symbol(
                id=row["id"],
                entity_id=row["entity_id"],
                symbol_type=row["symbol_type"],
                name=row["name"],
                qualified_name=row["qualified_name"],
                start_line=row["start_line"],
                end_line=row["end_line"],
                signature=row["signature"],
                language=row["language"],
            )
            for row in rows
        ]

    # -- embeddings --------------------------------------------------------

    def set_embedding(
        self,
        entity_id: str,
        *,
        chunk_id: Optional[int],
        vector_id: int,
        model: str,
        dim: int,
        model_version: str = "",
    ) -> int:
        with self._tx() as conn:
            row = None
            if chunk_id is not None:
                row = conn.execute(
                    "SELECT id FROM entity_embeddings WHERE chunk_id = ? AND model = ?",
                    (chunk_id, model),
                ).fetchone()
            if row is not None:
                conn.execute(
                    "UPDATE entity_embeddings SET vector_id = ?, dim = ?, "
                    "model_version = ?, created_at = ? WHERE id = ?",
                    (vector_id, dim, model_version, time.time(), row["id"]),
                )
                return int(row["id"])
            cursor = conn.execute(
                "INSERT INTO entity_embeddings (entity_id, chunk_id, vector_id, "
                "model, dim, model_version, created_at) VALUES (?,?,?,?,?,?,?)",
                (
                    entity_id,
                    chunk_id,
                    vector_id,
                    model,
                    dim,
                    model_version,
                    time.time(),
                ),
            )
            return int(cursor.lastrowid)

    def get_pending_embeddings(self, *, limit: int = 1000) -> List[sqlite3.Row]:
        return self._read(
            "SELECT * FROM entity_embeddings WHERE vector_id = -1 LIMIT ?",
            (max(1, limit),),
        )

    def reassign_embedding(
        self, embedding_id: int, entity_id: str, chunk_id: int
    ) -> None:
        """Move an embedding row to a new chunk without touching its vector."""
        with self._tx() as conn:
            conn.execute(
                "UPDATE entity_embeddings SET entity_id = ?, chunk_id = ? "
                "WHERE id = ?",
                (entity_id, chunk_id, embedding_id),
            )

    def update_vector_id(self, embedding_id: int, vector_id: int) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE entity_embeddings SET vector_id = ? WHERE id = ?",
                (vector_id, embedding_id),
            )

    def iter_chunks_for_index(
        self, *, limit: int = 100_000, offset: int = 0
    ) -> List[sqlite3.Row]:
        """Chunks that policy allowed and that still exist on disk."""
        return self._read(
            "SELECT c.*, e.name AS entity_name, e.canonical_path, "
            "e.properties AS entity_properties, m.modified_at "
            "FROM document_chunks c "
            "JOIN entities e ON e.entity_id = c.entity_id "
            "LEFT JOIN file_metadata m ON m.entity_id = c.entity_id "
            "WHERE e.namespace = 'pc' "
            "AND (m.access_status IS NULL OR m.access_status = 'ok') "
            "AND (m.index_status IS NULL OR m.index_status IN "
            "('content', 'embedded')) "
            "ORDER BY c.entity_id, c.chunk_index "
            "LIMIT ? OFFSET ?",
            (max(1, limit), max(0, offset)),
        )

    def clear_embeddings(self, *, model: Optional[str] = None) -> int:
        with self._tx() as conn:
            if model is None:
                cursor = conn.execute("DELETE FROM entity_embeddings")
            else:
                cursor = conn.execute(
                    "DELETE FROM entity_embeddings WHERE model = ?", (model,)
                )
        return int(cursor.rowcount or 0)

    # -- scan state --------------------------------------------------------

    def begin_scan(
        self, *, root: Optional[str] = None, scan_id: Optional[str] = None
    ) -> str:
        scan_id = scan_id or uuid.uuid4().hex
        now = time.time()
        self.set_index_state("scan_id", scan_id)
        self.set_index_state("scan_started", str(now))
        if root:
            self.set_index_state("scan_root", root)
        return scan_id

    def finish_scan(self, scan_id: str, *, status: str = "ok") -> None:
        self.set_index_state("scan_finished", str(time.time()))
        self.set_index_state("scan_status", status)
        self.set_index_state("last_reconcile", str(time.time()))

    def record_scan_error(
        self,
        scan_id: str,
        *,
        path: str,
        error_type: str,
        message: str = "",
        root: str = "",
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO scan_errors (scan_id, root, path, error_type, "
                "message, occurred_at) VALUES (?,?,?,?,?,?)",
                (scan_id, root, path, error_type, message, time.time()),
            )

    def set_index_state(self, key: str, value: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO index_state (key, value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                "updated_at = excluded.updated_at",
                (key, value, time.time()),
            )

    def get_index_state(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self._read_one("SELECT value FROM index_state WHERE key = ?", (key,))
        return row["value"] if row else default

    # -- statistics and integrity -----------------------------------------

    def get_graph_statistics(self) -> Dict[str, Any]:
        def scalar(sql: str, params: Sequence[Any] = ()) -> int:
            row = self._read_one(sql, params)
            return int(row[0]) if row else 0

        by_type = {
            row["entity_type"]: row["count"]
            for row in self._read(
                "SELECT entity_type, COUNT(*) AS count FROM entities "
                "GROUP BY entity_type ORDER BY count DESC"
            )
        }
        relations_by_type = {
            row["relation_type"]: row["count"]
            for row in self._read(
                "SELECT relation_type, COUNT(*) AS count FROM relations "
                "GROUP BY relation_type ORDER BY count DESC"
            )
        }
        return {
            "db_path": str(self.db_path),
            "schema_version": schema.schema_version(self._conn),
            "entities_total": scalar("SELECT COUNT(*) FROM entities"),
            "entities_by_type": by_type,
            "relations_total": scalar("SELECT COUNT(*) FROM relations"),
            "relations_by_type": relations_by_type,
            "chunks_total": scalar("SELECT COUNT(*) FROM document_chunks"),
            "symbols_total": scalar("SELECT COUNT(*) FROM code_symbols"),
            "embeddings_total": scalar("SELECT COUNT(*) FROM entity_embeddings"),
            "pending_embeddings": scalar(
                "SELECT COUNT(*) FROM entity_embeddings WHERE vector_id = -1"
            ),
            "scan_errors_total": scalar("SELECT COUNT(*) FROM scan_errors"),
        }

    def integrity_check(self) -> Dict[str, Any]:
        return schema.integrity_check(self._conn)

    # -- internals ---------------------------------------------------------

    def _descendant_rows(
        self,
        entity_id: str,
        *,
        max_depth: int = 50,
        limit: int = 100_000,
    ) -> List[sqlite3.Row]:
        return self._read(
            """
            WITH RECURSIVE sub(entity_id, depth) AS (
              SELECT entity_id, 0 FROM entities WHERE entity_id = ?
              UNION ALL
              SELECT e.entity_id, sub.depth + 1
              FROM entities e JOIN sub ON e.parent_id = sub.entity_id
              WHERE sub.depth < ?
            )
            SELECT e.*, MIN(sub.depth) AS depth
            FROM sub JOIN entities e ON e.entity_id = sub.entity_id
            GROUP BY e.entity_id
            ORDER BY depth, e.name
            LIMIT ?
            """,
            (entity_id, max_depth, max(1, limit)),
        )

    def _traverse_rows(
        self,
        entity_id: str,
        *,
        max_depth: int,
        relation_types: Optional[Sequence[str]],
        direction: str,
        limit: int,
    ) -> List[sqlite3.Row]:
        if direction == "out":
            join_sql = "JOIN reach ON r.source_id = reach.entity_id"
            next_sql = "r.target_id"
        else:
            join_sql = "JOIN reach ON r.target_id = reach.entity_id"
            next_sql = "r.source_id"

        params: List[Any] = [entity_id, max_depth]
        type_sql = ""
        if relation_types:
            type_sql = f" AND r.relation_type IN ({_placeholders(len(relation_types))})"
            params.extend(relation_types)
        params.append(max(1, limit))

        return self._read(
            f"""
            WITH RECURSIVE reach(entity_id, depth) AS (
              SELECT ?, 0
              UNION ALL
              SELECT {next_sql}, reach.depth + 1
              FROM relations r {join_sql}
              WHERE reach.depth < ?{type_sql}
            )
            SELECT entity_id, MIN(depth) AS depth
            FROM reach
            GROUP BY entity_id
            ORDER BY depth, entity_id
            LIMIT ?
            """,
            params,
        )

    def _related_rows(
        self,
        entity_id: str,
        *,
        relation_types: Optional[Iterable[str]],
        direction: str,
        limit: int,
    ) -> List[sqlite3.Row]:
        types = tuple(t.upper() for t in relation_types) if relation_types else None
        clauses: List[str] = []
        params: List[Any] = []

        if direction in ("out", "both"):
            out_clause = "source_id = ?"
            clauses.append(out_clause)
            params.append(entity_id)
        if direction in ("in", "both"):
            clauses.append("target_id = ?")
            params.append(entity_id)
        if not clauses:
            raise ValueError(f"invalid direction: {direction!r}")

        sql = "SELECT * FROM relations WHERE (" + " OR ".join(clauses) + ")"
        if types:
            sql += f" AND relation_type IN ({_placeholders(len(types))})"
            params.extend(types)
        sql += " ORDER BY confidence DESC, weight DESC LIMIT ?"
        params.append(max(1, limit))
        return self._read(sql, params)

    def _entities_by_ids(self, ids: Sequence[str]) -> List[Entity]:
        if not ids:
            return []
        rows = self._read(
            f"SELECT * FROM entities WHERE entity_id IN ({_placeholders(len(ids))})",
            tuple(ids),
        )
        by_id = {row["entity_id"]: self._row_to_entity(row) for row in rows}
        return [by_id[eid] for eid in ids if eid in by_id]

    def _relations_among(
        self,
        ids: Sequence[str],
        *,
        relation_types: Optional[Sequence[str]] = None,
    ) -> List[Relationship]:
        if not ids:
            return []
        params: List[Any] = list(ids) + list(ids)
        sql = (
            f"SELECT * FROM relations WHERE source_id IN ({_placeholders(len(ids))}) "
            f"AND target_id IN ({_placeholders(len(ids))})"
        )
        if relation_types:
            sql += f" AND relation_type IN ({_placeholders(len(relation_types))})"
            params.extend(relation_types)
        sql += " LIMIT ?"
        params.append(max(1, len(ids) * 4))
        return [self._row_to_relationship(row) for row in self._read(sql, params)]

    @staticmethod
    def _coerce_chunk(entity_id: str, chunk: Chunk | Dict[str, Any]) -> Chunk:
        if isinstance(chunk, Chunk):
            if chunk.entity_id != entity_id:
                chunk = Chunk(
                    entity_id=entity_id,
                    chunk_index=chunk.chunk_index,
                    text=chunk.text,
                    start_char=chunk.start_char,
                    end_char=chunk.end_char,
                    start_line=chunk.start_line,
                    end_line=chunk.end_line,
                    token_count=chunk.token_count,
                    content_hash=chunk.content_hash,
                )
            return chunk
        data = dict(chunk)
        data["entity_id"] = entity_id
        return Chunk(**data)

    @staticmethod
    def _row_to_chunk(row: sqlite3.Row) -> Chunk:
        return Chunk(
            id=row["id"],
            entity_id=row["entity_id"],
            chunk_index=row["chunk_index"],
            text=row["text"],
            start_char=row["start_char"],
            end_char=row["end_char"],
            start_line=row["start_line"],
            end_line=row["end_line"],
            token_count=row["token_count"],
            content_hash=row["content_hash"],
        )

    @staticmethod
    def _row_to_entity(row: sqlite3.Row) -> Entity:
        return Entity(
            entity_id=row["entity_id"],
            entity_type=row["entity_type"],
            name=row["name"],
            properties=_json_load(row["properties"]),
            created_at=row["created_at"] or 0.0,
            updated_at=row["updated_at"] or row["created_at"] or 0.0,
            namespace=row["namespace"] or "pc",
            parent_id=row["parent_id"],
            canonical_path=row["canonical_path"],
            path_hash=row["path_hash"],
        )

    @staticmethod
    def _row_to_relationship(row: sqlite3.Row) -> Relationship:
        return Relationship(
            source_id=row["source_id"],
            target_id=row["target_id"],
            relation_type=row["relation_type"],
            weight=row["weight"] if row["weight"] is not None else 1.0,
            properties=_json_load(row["properties"]),
            created_at=row["created_at"] or 0.0,
            source_entity_id=row["source_entity_id"],
            line=row["line"],
            method=row["method"],
            confidence=row["confidence"] if row["confidence"] is not None else 1.0,
            extracted_at=row["extracted_at"],
        )


__all__ = ["GraphStore", "default_db_path"]
