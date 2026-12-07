"""Schema creation, migration, and integrity tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from openjarvis.pc_intelligence.graph import (
    GraphStore,
    GraphVersionError,
    schema,
)

LEGACY_DDL = """
CREATE TABLE entities (
    entity_id   TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    name        TEXT NOT NULL,
    properties  TEXT DEFAULT '{}',
    created_at  REAL
);
CREATE TABLE relations (
    id            INTEGER PRIMARY KEY,
    source_id     TEXT NOT NULL,
    target_id     TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    weight        REAL DEFAULT 1.0,
    properties    TEXT DEFAULT '{}',
    created_at    REAL,
    FOREIGN KEY (source_id) REFERENCES entities(entity_id),
    FOREIGN KEY (target_id) REFERENCES entities(entity_id)
);
CREATE INDEX idx_relations_source ON relations(source_id);
CREATE INDEX idx_relations_target ON relations(target_id);
CREATE INDEX idx_relations_type ON relations(relation_type);
CREATE INDEX idx_entities_type ON entities(entity_type);
"""


def _make_legacy_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    conn.executescript(LEGACY_DDL)
    conn.executemany(
        "INSERT INTO entities(entity_id, entity_type, name, properties, created_at) "
        "VALUES (?,?,?,?,?)",
        [
            ("e1", "tool", "Calculator", "{}", 1.0),
            ("e2", "agent", "Bot", "{}", 2.0),
            ("e3", "concept", "ML", "{}", 3.0),
        ],
    )
    conn.executemany(
        "INSERT INTO relations(source_id, target_id, relation_type, weight, "
        "properties, created_at) VALUES (?,?,?,?,?,?)",
        [
            ("e1", "e2", "uses", 1.0, "{}", 1.0),
            ("e1", "e2", "uses", 2.0, "{}", 2.0),  # duplicate edge
            ("e1", "missing", "uses", 1.0, "{}", 3.0),  # orphan endpoint
        ],
    )
    conn.commit()
    conn.close()


def test_fresh_schema_creates_every_table(tmp_path: Path) -> None:
    db = tmp_path / "graph.db"
    store = GraphStore(db)
    try:
        conn = store.connection
        for table in schema.REQUIRED_TABLES:
            assert schema.table_exists(conn, table), table
        assert schema.schema_version(conn) == schema.SCHEMA_VERSION
        assert store.integrity_check()["ok"] is True
    finally:
        store.close()


def test_reopen_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "graph.db"
    GraphStore(db).close()
    store = GraphStore(db)
    try:
        assert schema.schema_version(store.connection) == schema.SCHEMA_VERSION
    finally:
        store.close()


def test_version_newer_than_code_is_refused(tmp_path: Path) -> None:
    db = tmp_path / "graph.db"
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()

    with pytest.raises(GraphVersionError):
        GraphStore(db)


def test_migration_from_legacy_v0(tmp_path: Path) -> None:
    db = tmp_path / "graph.db"
    _make_legacy_db(db)

    store = GraphStore(db, backup_dir=tmp_path / "backups")
    try:
        conn = store.connection

        # version and tables
        assert schema.schema_version(conn) == schema.SCHEMA_VERSION
        for table in schema.REQUIRED_TABLES:
            assert schema.table_exists(conn, table), table

        # new columns exist
        entity_columns = schema.column_names(conn, "entities")
        expected_entity_columns = {
            "namespace",
            "parent_id",
            "canonical_path",
            "path_hash",
            "updated_at",
        }
        assert expected_entity_columns <= entity_columns
        relation_columns = schema.column_names(conn, "relations")
        expected_relation_columns = {
            "source_entity_id",
            "line",
            "method",
            "confidence",
            "extracted_at",
        }
        assert expected_relation_columns <= relation_columns

        # legacy data preserved, duplicates and orphans removed
        assert conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM relations").fetchone()[0] == 1
        assert schema.index_exists(conn, "ux_relations_edge")

        # namespaced defaults applied to old rows
        namespaces = {
            row[0] for row in conn.execute("SELECT DISTINCT namespace FROM entities")
        }
        assert namespaces == {"pc"}

        # integrity
        assert store.integrity_check()["ok"] is True

        # ledger has exactly one row
        assert conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] == 1
    finally:
        store.close()

    # a backup was taken before migration
    backups = list((tmp_path / "backups").rglob("graph.db"))
    assert backups, "expected a pre-migration backup"


def test_second_open_does_not_remigrate(tmp_path: Path) -> None:
    db = tmp_path / "graph.db"
    _make_legacy_db(db)
    GraphStore(db, backup_dir=tmp_path / "backups").close()

    store = GraphStore(db, backup_dir=tmp_path / "backups")
    try:
        count = store.connection.execute(
            "SELECT COUNT(*) FROM schema_migrations"
        ).fetchone()[0]
        assert count == 1
    finally:
        store.close()
