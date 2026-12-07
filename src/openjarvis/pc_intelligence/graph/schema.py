"""Schema creation, migration, and integrity checks for the PC graph.

The database is the single ``knowledge_graph.db`` file. Version 0 is the
pre-existing ``entities``/``relations`` pair created by
``tools/storage/knowledge_graph.py``; version 1 is the PC graph described in
``GRAPH_DATABASE_SCHEMA.md``.

Every mutation runs inside ``BEGIN IMMEDIATE`` and migrations are preceded by a
consistent SQLite backup. Nothing here recreates or truncates a database.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Iterable, Optional, Sequence

from .errors import GraphSchemaError, GraphVersionError

SCHEMA_VERSION = 1

REQUIRED_TABLES = frozenset(
    {
        "entities",
        "relations",
        "file_metadata",
        "document_chunks",
        "content_fts",
        "code_symbols",
        "entity_embeddings",
        "file_hashes",
        "index_state",
        "scan_errors",
        "schema_migrations",
    }
)

# ---------------------------------------------------------------------------
# DDL
# ---------------------------------------------------------------------------

_TABLE_STATEMENTS: Sequence[str] = (
    """
    CREATE TABLE IF NOT EXISTS entities (
      entity_id      TEXT PRIMARY KEY,
      entity_type    TEXT NOT NULL,
      name           TEXT NOT NULL,
      properties     TEXT NOT NULL DEFAULT '{}',
      created_at     REAL,
      updated_at     REAL,
      namespace      TEXT NOT NULL DEFAULT 'pc',
      parent_id      TEXT REFERENCES entities(entity_id) ON DELETE SET NULL,
      canonical_path TEXT,
      path_hash      TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS relations (
      id               INTEGER PRIMARY KEY,
      source_id        TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
      target_id        TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
      relation_type    TEXT NOT NULL,
      weight           REAL NOT NULL DEFAULT 1.0,
      properties       TEXT NOT NULL DEFAULT '{}',
      created_at       REAL,
      source_entity_id TEXT REFERENCES entities(entity_id) ON DELETE SET NULL,
      line             INTEGER,
      method           TEXT,
      confidence       REAL NOT NULL DEFAULT 1.0,
      extracted_at     REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS file_metadata (
      entity_id         TEXT PRIMARY KEY
                        REFERENCES entities(entity_id) ON DELETE CASCADE,
      size_bytes        INTEGER,
      ext               TEXT,
      mime              TEXT,
      created_at        REAL,
      modified_at       REAL,
      accessed_at       REAL,
      content_hash      TEXT,
      hash_algo         TEXT NOT NULL DEFAULT 'sha256',
      index_status      TEXT NOT NULL DEFAULT 'pending',
      access_status     TEXT NOT NULL DEFAULT 'ok',
      extraction_status TEXT NOT NULL DEFAULT 'none',
      last_scanned      REAL,
      last_indexed      REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS document_chunks (
      id           INTEGER PRIMARY KEY,
      entity_id    TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
      chunk_index  INTEGER NOT NULL,
      text         TEXT NOT NULL,
      start_char   INTEGER,
      end_char     INTEGER,
      start_line   INTEGER,
      end_line     INTEGER,
      token_count  INTEGER,
      content_hash TEXT,
      UNIQUE(entity_id, chunk_index)
    )
    """,
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS content_fts USING fts5(
      text,
      content='document_chunks',
      content_rowid='id',
      tokenize='porter unicode61'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS code_symbols (
      id             INTEGER PRIMARY KEY,
      entity_id      TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
      symbol_type    TEXT NOT NULL,
      name           TEXT NOT NULL,
      qualified_name TEXT,
      start_line     INTEGER,
      end_line       INTEGER,
      signature      TEXT,
      language       TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS entity_embeddings (
      id            INTEGER PRIMARY KEY,
      entity_id     TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
      chunk_id      INTEGER REFERENCES document_chunks(id) ON DELETE CASCADE,
      vector_id     INTEGER NOT NULL,
      model         TEXT NOT NULL,
      dim           INTEGER NOT NULL,
      model_version TEXT NOT NULL DEFAULT '',
      created_at    REAL,
      UNIQUE(chunk_id, model)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS file_hashes (
      entity_id    TEXT PRIMARY KEY REFERENCES entities(entity_id) ON DELETE CASCADE,
      size_bytes   INTEGER,
      mtime        REAL,
      quick_hash   TEXT,
      content_hash TEXT,
      hash_algo    TEXT NOT NULL DEFAULT 'sha256',
      hashed_at    REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS index_state (
      key        TEXT PRIMARY KEY,
      value      TEXT,
      updated_at REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_errors (
      id          INTEGER PRIMARY KEY,
      scan_id     TEXT,
      root        TEXT,
      path        TEXT,
      error_type  TEXT NOT NULL,
      message     TEXT,
      occurred_at REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version     INTEGER PRIMARY KEY,
      applied_at  REAL,
      description TEXT
    )
    """,
)

_INDEX_STATEMENTS: Sequence[str] = (
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_entities_path "
    "ON entities(namespace, canonical_path) WHERE canonical_path IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS ix_entities_parent ON entities(parent_id)",
    "CREATE INDEX IF NOT EXISTS ix_entities_type ON entities(entity_type)",
    "CREATE INDEX IF NOT EXISTS ix_entities_hash ON entities(namespace, path_hash)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_relations_edge "
    "ON relations(source_id, target_id, relation_type)",
    "CREATE INDEX IF NOT EXISTS ix_relations_source ON relations(source_id)",
    "CREATE INDEX IF NOT EXISTS ix_relations_target ON relations(target_id)",
    "CREATE INDEX IF NOT EXISTS ix_relations_type ON relations(relation_type)",
    "CREATE INDEX IF NOT EXISTS ix_file_meta_status ON file_metadata(index_status)",
    "CREATE INDEX IF NOT EXISTS ix_file_meta_hash ON file_metadata(content_hash)",
    "CREATE INDEX IF NOT EXISTS ix_chunks_entity ON document_chunks(entity_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_symbols_natural ON code_symbols("
    "entity_id, COALESCE(qualified_name, name), COALESCE(start_line, -1))",
    "CREATE INDEX IF NOT EXISTS ix_symbols_name ON code_symbols(name)",
    "CREATE INDEX IF NOT EXISTS ix_symbols_entity ON code_symbols(entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_emb_entity ON entity_embeddings(entity_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_emb_vector "
    "ON entity_embeddings(model, vector_id)",
    "CREATE INDEX IF NOT EXISTS ix_scan_errors_scan ON scan_errors(scan_id)",
)

_TRIGGER_STATEMENTS: Sequence[str] = (
    """
    CREATE TRIGGER IF NOT EXISTS document_chunks_ai
    AFTER INSERT ON document_chunks BEGIN
      INSERT INTO content_fts(rowid, text) VALUES (new.id, new.text);
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS document_chunks_ad
    AFTER DELETE ON document_chunks BEGIN
      INSERT INTO content_fts(content_fts, rowid, text)
      VALUES ('delete', old.id, old.text);
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS document_chunks_au
    AFTER UPDATE ON document_chunks BEGIN
      INSERT INTO content_fts(content_fts, rowid, text)
      VALUES ('delete', old.id, old.text);
      INSERT INTO content_fts(rowid, text) VALUES (new.id, new.text);
    END
    """,
)

#: Columns added to the legacy v0 tables.
_ENTITY_COLUMNS = (
    ("updated_at", "REAL"),
    ("namespace", "TEXT NOT NULL DEFAULT 'pc'"),
    (
        "parent_id",
        "TEXT REFERENCES entities(entity_id) ON DELETE SET NULL",
    ),
    ("canonical_path", "TEXT"),
    ("path_hash", "TEXT"),
)

_RELATION_COLUMNS = (
    (
        "source_entity_id",
        "TEXT REFERENCES entities(entity_id) ON DELETE SET NULL",
    ),
    ("line", "INTEGER"),
    ("method", "TEXT"),
    ("confidence", "REAL NOT NULL DEFAULT 1.0"),
    ("extracted_at", "REAL"),
)


# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------


def connect(db_path: str | Path, *, readonly: bool = False) -> sqlite3.Connection:
    """Open a connection with the pragmas this schema requires."""
    path = Path(db_path)
    if readonly:
        if not path.exists():
            raise GraphSchemaError(f"database does not exist: {path}")
        uri = path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(
            uri, uri=True, isolation_level=None, check_same_thread=False
        )
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(path), isolation_level=None, check_same_thread=False
        )

    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    if not readonly:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    return conn


# ---------------------------------------------------------------------------
# Introspection helpers
# ---------------------------------------------------------------------------


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def column_names(conn: sqlite3.Connection, table: str) -> set[str]:
    return {
        row["name"] if isinstance(row, sqlite3.Row) else row[1]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }


def index_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def schema_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def _add_column(
    conn: sqlite3.Connection, table: str, column: str, ddl: str
) -> None:
    if column not in column_names(conn, table):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _run(conn: sqlite3.Connection, statements: Iterable[str]) -> None:
    for statement in statements:
        conn.execute(statement)


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------


def backup_database(
    db_path: str | Path,
    *,
    backup_dir: str | Path | None = None,
) -> Optional[Path]:
    """Take a consistent copy of *db_path* before a migration.

    Returns the backup path, or ``None`` when the source is empty/new.
    """
    source = Path(db_path)
    if not source.exists() or source.stat().st_size == 0:
        return None

    base = Path(backup_dir) if backup_dir is not None else source.parent / "backups"
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    target_dir = base / stamp
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / source.name

    src = sqlite3.connect(str(source))
    try:
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return target


def _create_fresh(conn: sqlite3.Connection) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        _run(conn, _TABLE_STATEMENTS)
        _run(conn, _INDEX_STATEMENTS)
        _run(conn, _TRIGGER_STATEMENTS)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at, description) "
            "VALUES (?, ?, ?)",
            (SCHEMA_VERSION, time.time(), "pc knowledge graph v1 (fresh)"),
        )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _migrate_v0(
    conn: sqlite3.Connection,
    *,
    db_path: Optional[Path],
    backup_dir: Optional[Path],
) -> None:
    if db_path is not None:
        backup_database(db_path, backup_dir=backup_dir)

    conn.execute("BEGIN IMMEDIATE")
    try:
        # M1 — migration ledger
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
              version     INTEGER PRIMARY KEY,
              applied_at  REAL,
              description TEXT
            )
            """
        )

        # M2 — extend entities
        for column, ddl in _ENTITY_COLUMNS:
            _add_column(conn, "entities", column, ddl)
        _run(conn, _INDEX_STATEMENTS[:4])

        # M3 — extend relations, drop orphans, dedupe, then add the unique edge
        for column, ddl in _RELATION_COLUMNS:
            _add_column(conn, "relations", column, ddl)

        conn.execute(
            "DELETE FROM relations "
            "WHERE source_id NOT IN (SELECT entity_id FROM entities) "
            "   OR target_id NOT IN (SELECT entity_id FROM entities)"
        )
        conn.execute(
            "DELETE FROM relations WHERE id NOT IN ("
            "  SELECT MIN(id) FROM relations "
            "  GROUP BY source_id, target_id, relation_type)"
        )
        _run(conn, _INDEX_STATEMENTS[4:8])

        # M4 — new tables and their indexes
        _run(conn, _TABLE_STATEMENTS[2:])
        _run(conn, _INDEX_STATEMENTS[8:])

        # M5 — full-text index and triggers
        _run(conn, _TRIGGER_STATEMENTS)

        # M7 — stamp
        conn.execute(
            "INSERT OR REPLACE INTO schema_migrations("
            "version, applied_at, description) VALUES (?, ?, ?)",
            (SCHEMA_VERSION, time.time(), "migrated from v0"),
        )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _verify(conn: sqlite3.Connection) -> None:
    missing = sorted(
        name for name in REQUIRED_TABLES if not table_exists(conn, name)
    )
    if missing:
        raise GraphSchemaError(
            "schema version is current but required tables are missing: "
            + ", ".join(missing)
        )


def ensure_schema(
    conn: sqlite3.Connection,
    *,
    db_path: str | Path | None = None,
    backup_dir: str | Path | None = None,
) -> int:
    """Create, migrate, or verify the schema. Returns the schema version."""
    version = schema_version(conn)

    if version > SCHEMA_VERSION:
        raise GraphVersionError(
            f"database schema version {version} is newer than supported "
            f"version {SCHEMA_VERSION}"
        )

    if version == SCHEMA_VERSION:
        _verify(conn)
        return version

    has_entities = table_exists(conn, "entities")
    has_ledger = table_exists(conn, "schema_migrations")

    if not has_entities and not has_ledger:
        _create_fresh(conn)
        return SCHEMA_VERSION

    if has_entities:
        _migrate_v0(
            conn,
            db_path=Path(db_path) if db_path is not None else None,
            backup_dir=Path(backup_dir) if backup_dir is not None else None,
        )
        _verify(conn)
        return SCHEMA_VERSION

    raise GraphSchemaError(
        "database is neither empty nor a recognised v0 graph; refusing to "
        "modify it"
    )


# ---------------------------------------------------------------------------
# Integrity
# ---------------------------------------------------------------------------


def integrity_check(
    conn: sqlite3.Connection,
    *,
    check_fts: bool = True,
) -> dict[str, object]:
    """Run structural, foreign-key, and FTS consistency checks."""
    result: dict[str, object] = {}

    row = conn.execute("PRAGMA integrity_check").fetchone()
    integrity = row[0] if row else "unknown"
    result["integrity"] = integrity
    result["foreign_keys"] = [
        tuple(r) for r in conn.execute("PRAGMA foreign_key_check").fetchall()
    ]

    if check_fts and table_exists(conn, "content_fts"):
        try:
            conn.execute(
                "INSERT INTO content_fts(content_fts) VALUES('integrity-check')"
            )
            result["fts"] = "ok"
        except sqlite3.DatabaseError as exc:  # pragma: no cover - corruption path
            result["fts"] = f"error: {exc}"

    result["ok"] = (
        integrity == "ok"
        and not result["foreign_keys"]
        and result.get("fts", "ok") == "ok"
    )
    return result


def rebuild_fts(conn: sqlite3.Connection) -> None:
    """Rebuild the external-content FTS index from ``document_chunks``."""
    if not table_exists(conn, "content_fts"):
        raise GraphSchemaError("content_fts does not exist")
    conn.execute("INSERT INTO content_fts(content_fts) VALUES('rebuild')")


def checkpoint(conn: sqlite3.Connection) -> None:
    """Flush the WAL; safe to call on close."""
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.DatabaseError:
        pass


__all__ = [
    "SCHEMA_VERSION",
    "REQUIRED_TABLES",
    "connect",
    "table_exists",
    "column_names",
    "index_exists",
    "schema_version",
    "backup_database",
    "ensure_schema",
    "integrity_check",
    "rebuild_fts",
    "checkpoint",
]
