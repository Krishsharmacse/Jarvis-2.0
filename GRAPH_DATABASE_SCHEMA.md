# GRAPH_DATABASE_SCHEMA.md

> Phase 1 deliverable — physical schema, constraints, indexes, FTS design,
> migration and rollback plan for the PC knowledge graph.
>
> **Status:** the DDL below was executed against a throwaway SQLite database and
> validated (FTS5 search, recursive CTEs, unique edges, unique paths, cascade
> delete, `integrity_check`, `foreign_key_check`). It has **not** been applied to
> `~/.openjarvis/knowledge_graph.db`. See §13 for the validation transcript.

## 1. Database

| Property | Value |
|---|---|
| File | `~/.openjarvis/knowledge_graph.db` |
| Engine | SQLite 3.53.1 (bundled with Python 3.11) |
| Journal | WAL |
| Sync | `NORMAL` |
| FK enforcement | `PRAGMA foreign_keys = ON` on every connection |
| Busy timeout | 5000 ms |
| Encoding | UTF-8 |
| Namespaces | `pc` (filesystem graph), `agent` (existing `kg_*` memory) |
| Schema version | `PRAGMA user_version = 1` |

One database, two namespaces. The existing `entities` / `relations` tables are
extended in place; no second graph database is created.

---

## 2. Complete DDL

```sql
-- Connection setup (per connection, before use)
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

-- ---------------------------------------------------------------------------
-- Nodes
-- ---------------------------------------------------------------------------
CREATE TABLE entities (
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
);

CREATE UNIQUE INDEX ux_entities_path
  ON entities(namespace, canonical_path)
  WHERE canonical_path IS NOT NULL;
CREATE INDEX ix_entities_parent ON entities(parent_id);
CREATE INDEX ix_entities_type   ON entities(entity_type);
CREATE INDEX ix_entities_hash   ON entities(namespace, path_hash);

-- ---------------------------------------------------------------------------
-- Edges
-- ---------------------------------------------------------------------------
CREATE TABLE relations (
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
);

CREATE UNIQUE INDEX ux_relations_edge
  ON relations(source_id, target_id, relation_type);
CREATE INDEX ix_relations_source ON relations(source_id);
CREATE INDEX ix_relations_target ON relations(target_id);
CREATE INDEX ix_relations_type   ON relations(relation_type);

-- ---------------------------------------------------------------------------
-- File metadata (1:1 with file/directory entities)
-- ---------------------------------------------------------------------------
CREATE TABLE file_metadata (
  entity_id         TEXT PRIMARY KEY REFERENCES entities(entity_id) ON DELETE CASCADE,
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
);

CREATE INDEX ix_file_meta_status ON file_metadata(index_status);
CREATE INDEX ix_file_meta_hash   ON file_metadata(content_hash);

-- ---------------------------------------------------------------------------
-- Chunks (the only stored copy of extracted text)
-- ---------------------------------------------------------------------------
CREATE TABLE document_chunks (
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
);

CREATE INDEX ix_chunks_entity ON document_chunks(entity_id);

-- ---------------------------------------------------------------------------
-- Full-text index (external content over document_chunks)
-- ---------------------------------------------------------------------------
CREATE VIRTUAL TABLE content_fts USING fts5(
  text,
  content='document_chunks',
  content_rowid='id',
  tokenize='porter unicode61'
);

CREATE TRIGGER document_chunks_ai AFTER INSERT ON document_chunks BEGIN
  INSERT INTO content_fts(rowid, text) VALUES (new.id, new.text);
END;

CREATE TRIGGER document_chunks_ad AFTER DELETE ON document_chunks BEGIN
  INSERT INTO content_fts(content_fts, rowid, text)
  VALUES ('delete', old.id, old.text);
END;

CREATE TRIGGER document_chunks_au AFTER UPDATE ON document_chunks BEGIN
  INSERT INTO content_fts(content_fts, rowid, text)
  VALUES ('delete', old.id, old.text);
  INSERT INTO content_fts(rowid, text) VALUES (new.id, new.text);
END;

-- ---------------------------------------------------------------------------
-- Code symbols
-- ---------------------------------------------------------------------------
CREATE TABLE code_symbols (
  id             INTEGER PRIMARY KEY,
  entity_id      TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  symbol_type    TEXT NOT NULL,      -- module|class|function|method|api|config_ref
  name           TEXT NOT NULL,
  qualified_name TEXT,
  start_line     INTEGER,
  end_line       INTEGER,
  signature      TEXT,
  language       TEXT
);

CREATE UNIQUE INDEX ux_symbols_natural
  ON code_symbols(entity_id, COALESCE(qualified_name, name), COALESCE(start_line, -1));
CREATE INDEX ix_symbols_name   ON code_symbols(name);
CREATE INDEX ix_symbols_entity ON code_symbols(entity_id);

-- ---------------------------------------------------------------------------
-- Vector mapping (FAISS is derived; this table is authoritative)
-- ---------------------------------------------------------------------------
CREATE TABLE entity_embeddings (
  id            INTEGER PRIMARY KEY,
  entity_id     TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  chunk_id      INTEGER REFERENCES document_chunks(id) ON DELETE CASCADE,
  vector_id     INTEGER NOT NULL,
  model         TEXT NOT NULL,
  dim           INTEGER NOT NULL,
  model_version TEXT NOT NULL DEFAULT '',
  created_at    REAL,
  UNIQUE(chunk_id, model)
);

CREATE INDEX ix_emb_entity ON entity_embeddings(entity_id);
CREATE UNIQUE INDEX ux_emb_vector ON entity_embeddings(model, vector_id);

-- ---------------------------------------------------------------------------
-- Hashes (incremental scans)
-- ---------------------------------------------------------------------------
CREATE TABLE file_hashes (
  entity_id    TEXT PRIMARY KEY REFERENCES entities(entity_id) ON DELETE CASCADE,
  size_bytes   INTEGER,
  mtime        REAL,
  quick_hash   TEXT,
  content_hash TEXT,
  hash_algo    TEXT NOT NULL DEFAULT 'sha256',
  hashed_at    REAL
);

-- ---------------------------------------------------------------------------
-- Scan state and errors
-- ---------------------------------------------------------------------------
CREATE TABLE index_state (
  key        TEXT PRIMARY KEY,
  value      TEXT,
  updated_at REAL
);

CREATE TABLE scan_errors (
  id          INTEGER PRIMARY KEY,
  scan_id     TEXT,
  root        TEXT,
  path        TEXT,
  error_type  TEXT NOT NULL,
  message     TEXT,
  occurred_at REAL
);

CREATE INDEX ix_scan_errors_scan ON scan_errors(scan_id);

-- ---------------------------------------------------------------------------
-- Migrations
-- ---------------------------------------------------------------------------
CREATE TABLE schema_migrations (
  version     INTEGER PRIMARY KEY,
  applied_at  REAL,
  description TEXT
);

PRAGMA user_version = 1;
```

---

## 3. Table rationale

### `entities`

- `entity_type` is open-ended but validated by the service against a known set:
  `drive, directory, file, project, module, class, function, method, package,
  document, api, database, config, service, concept`.
- `parent_id` is the containment edge. `ON DELETE SET NULL` is deliberate:
  deleting a folder entity must not silently cascade-delete every file row; the
  service performs an ordered delete in a transaction. Child tables use
  `ON DELETE CASCADE` because their lifetime is tied to the entity.
- `canonical_path` is nullable: symbols, packages, APIs and concepts have no
  path. The partial unique index therefore applies only to path-bearing nodes.
- `path_hash` enables O(1) lookup without comparing long strings.
- `properties` is JSON for extractor-specific data (language, git remote,
  link target, project type). It is never used for security decisions.

### `relations`

- The unique edge index makes re-extraction idempotent.
- `source_entity_id` is provenance, distinct from `source_id` (the edge's tail).
  Example: `server.ts IMPORTS auth.ts`, with `source_entity_id = server.ts`,
  `line = 1`.
- `confidence` drives ranking and UI filtering.
- `ON DELETE CASCADE` on endpoints removes edges when a node disappears;
  `source_entity_id` uses `SET NULL` so an edge can outlive its evidence file if
  it was user-asserted.

### `file_metadata`

- `index_status` is the per-file state machine:
  `pending → metadata → content → embedded`, or `error` / `denied`.
- `access_status`: `ok | denied | missing | unreadable`.
- `extraction_status`: `none | ok | unsupported | error | denied`.
- `content_hash` duplicates `file_hashes.content_hash` for query convenience;
  `file_hashes` is the canonical incremental-scan record.

### `document_chunks`

- Text is stored **once**. `content_fts` reads from this table.
- `start_line` / `end_line` give the model a citable location.
- `UNIQUE(entity_id, chunk_index)` makes replacement deterministic.
- Re-indexing a file is: `DELETE FROM document_chunks WHERE entity_id = ?`
  followed by inserts, in one transaction. The delete trigger removes old FTS
  rows; the insert trigger adds new ones.

### `content_fts`

- External-content FTS5 (`content='document_chunks'`, `content_rowid='id'`).
- Only `text` is indexed. Path and title come from a join, avoiding duplication.
- `tokenize='porter unicode61'` matches the existing `documents_fts` and
  `knowledge_fts` choice.
- `snippet(content_fts, 0, '[', ']', '...', 12)` produces highlighted excerpts.
- FTS5 commands used operationally:
  `INSERT INTO content_fts(content_fts) VALUES('integrity-check');`
  and `...('rebuild');`.

### `code_symbols`

- Natural key uses `COALESCE` so rows with a NULL `qualified_name` or
  `start_line` still deduplicate.
- `symbol_type` includes `api` and `config_ref` so API/config entities can be
  linked without separate tables.

### `entity_embeddings`

- `vector_id` is the FAISS row. This is the fix for the current
  `faiss_row == chunks.id - 1` assumption.
- `model`, `dim`, `model_version` make a model change detectable.
- `UNIQUE(chunk_id, model)` allows one vector per chunk per model (useful for
  A/B embedding evaluation); production uses one model at a time.
- `vector_id = -1` means "pending"; the next start rebuilds the vector index.

### `file_hashes`

- `quick_hash` = SHA1 of `(size, mtime, first 64 KiB, last 64 KiB)`. Cheap.
- `content_hash` = full SHA256, computed only when the quick hash changes or when
  duplicate detection needs it.
- `hashed_at` allows a staleness policy.

### `index_state`

Well-known keys:

| Key | Meaning |
|---|---|
| `schema_version` | mirrors `PRAGMA user_version` |
| `scan_id` | current/last scan UUID |
| `scan_started` / `scan_finished` | epoch seconds |
| `scan_cursor` | JSON `{root, relative_path, depth}` for resume |
| `embedding_model` / `embedding_dim` | active model |
| `vector_count` | FAISS `ntotal` at last write |
| `last_reconcile` | epoch seconds |

### `scan_errors`

One row per non-fatal problem. `error_type` ∈ `permission, missing, too_large,
unsupported, policy_denied, reparse_escape, parse_error, db_error`. Never used to
decide access; purely diagnostic.

---

## 4. Relationship vocabulary

| `relation_type` | Typical tail → head | Extractor |
|---|---|---|
| `CONTAINS` | dir/project → file/dir | scanner |
| `BELONGS_TO` | file → project | project detector |
| `IMPORTS` | file/module → file/module/package | AST / regex |
| `CALLS` | function → function | AST |
| `DEFINES` | file/module → class/function | AST |
| `DEPENDS_ON` | project/module → package | manifest parser |
| `REFERENCES` | file → file/symbol/config | AST / regex |
| `USES` | project/file → api/database/config | heuristic |
| `CONNECTS_TO` | service → database/api | config heuristic |
| `MENTIONS` | document → entity/concept | text extraction |
| `DOCUMENTS` | document → file/project/api | heuristic |
| `CONFIGURES` | config → service/project | config parser |

Confidence guidance: `1.0` AST, `0.9` manifest, `0.7–0.8` regex, `0.4–0.6`
heuristic, `1.0` user-asserted (`method='user'`).

---

## 5. Index strategy

| Index | Query it serves |
|---|---|
| `ux_entities_path` | exact path lookup / duplicate prevention |
| `ix_entities_parent` | children of a directory/project |
| `ix_entities_type` | "all projects", "all documents" |
| `ix_entities_hash` | path hash lookup |
| `ux_relations_edge` | idempotent edge upsert |
| `ix_relations_source` | outgoing edges (imports, calls) |
| `ix_relations_target` | incoming edges (who depends on this) |
| `ix_relations_type` | "all IMPORTS" |
| `ix_file_meta_status` | resume pending work |
| `ix_file_meta_hash` | duplicate detection |
| `ix_chunks_entity` | replace chunks for a file |
| `ix_symbols_name` | find a function by name |
| `ix_emb_entity` | vectors for an entity |
| `ux_emb_vector` | map FAISS row → chunk |
| `ix_scan_errors_scan` | scan report |

No index on `properties` (JSON); queries use typed columns.

---

## 6. Recursive query patterns

### 6.1 Descendants (containment)

```sql
WITH RECURSIVE tree(entity_id, depth) AS (
  SELECT entity_id, 0 FROM entities WHERE entity_id = :root
  UNION ALL
  SELECT e.entity_id, t.depth + 1
  FROM entities e
  JOIN tree t ON e.parent_id = t.entity_id
  WHERE t.depth < :max_depth
)
SELECT e.entity_id, e.entity_type, e.name, e.canonical_path, t.depth
FROM tree t JOIN entities e ON e.entity_id = t.entity_id
ORDER BY t.depth, e.name
LIMIT :limit;
```

### 6.2 Dependency closure

```sql
WITH RECURSIVE reach(entity_id, depth) AS (
  SELECT target_id, 1
  FROM relations
  WHERE source_id = :seed AND relation_type IN ('IMPORTS','DEPENDS_ON','CALLS')
  UNION
  SELECT r.target_id, reach.depth + 1
  FROM relations r
  JOIN reach ON r.source_id = reach.entity_id
  WHERE r.relation_type IN ('IMPORTS','DEPENDS_ON','CALLS')
    AND reach.depth < :max_depth
)
SELECT DISTINCT e.*
FROM reach JOIN entities e ON e.entity_id = reach.entity_id
LIMIT :limit;
```

`UNION` (not `UNION ALL`) is mandatory to break cycles.

### 6.3 Reverse dependencies

Same as 6.2 with `target_id = :seed` and recursion on `source_id`.

### 6.4 Related files

```sql
SELECT e.entity_id, e.canonical_path, r.relation_type, r.confidence
FROM relations r
JOIN entities e ON e.entity_id = r.target_id
WHERE r.source_id = :seed
UNION
SELECT e.entity_id, e.canonical_path, r.relation_type, r.confidence
FROM relations r
JOIN entities e ON e.entity_id = r.source_id
WHERE r.target_id = :seed
ORDER BY confidence DESC
LIMIT :limit;
```

---

## 7. Migration plan

Target: existing `knowledge_graph.db` with the v0 schema (`entities`,
`relations`, indexes) — or an empty/nonexistent file.

All steps run in one `BEGIN IMMEDIATE` transaction per group, after a backup.

### M0 — Preconditions

1. Stop OpenJarvis processes holding the DB.
2. Copy `knowledge_graph.db` → `~/.openjarvis/backups/<utc>/knowledge_graph.db`.
3. `PRAGMA integrity_check` must return `ok`.
4. Read `PRAGMA user_version`.
   - `0` → run M1–M7.
   - `1` → already migrated; verify only.
   - `>1` → refuse; code is older than schema.

### M1 — Migration ledger

```sql
CREATE TABLE IF NOT EXISTS schema_migrations (
  version     INTEGER PRIMARY KEY,
  applied_at  REAL,
  description TEXT
);
```

### M2 — Extend `entities`

```sql
ALTER TABLE entities ADD COLUMN updated_at REAL;
ALTER TABLE entities ADD COLUMN namespace TEXT NOT NULL DEFAULT 'pc';
ALTER TABLE entities ADD COLUMN parent_id TEXT REFERENCES entities(entity_id) ON DELETE SET NULL;
ALTER TABLE entities ADD COLUMN canonical_path TEXT;
ALTER TABLE entities ADD COLUMN path_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS ux_entities_path
  ON entities(namespace, canonical_path) WHERE canonical_path IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_entities_parent ON entities(parent_id);
CREATE INDEX IF NOT EXISTS ix_entities_type   ON entities(entity_type);
CREATE INDEX IF NOT EXISTS ix_entities_hash   ON entities(namespace, path_hash);
```

Existing rows get `namespace='pc'` and `canonical_path=NULL`, so the partial
unique index is satisfied.

### M3 — Extend `relations` and dedupe

```sql
ALTER TABLE relations ADD COLUMN source_entity_id TEXT REFERENCES entities(entity_id) ON DELETE SET NULL;
ALTER TABLE relations ADD COLUMN line INTEGER;
ALTER TABLE relations ADD COLUMN method TEXT;
ALTER TABLE relations ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0;
ALTER TABLE relations ADD COLUMN extracted_at REAL;

-- Dedupe before adding the unique index. Keep the oldest row.
DELETE FROM relations
WHERE id NOT IN (
  SELECT MIN(id) FROM relations GROUP BY source_id, target_id, relation_type
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_relations_edge
  ON relations(source_id, target_id, relation_type);
CREATE INDEX IF NOT EXISTS ix_relations_source ON relations(source_id);
CREATE INDEX IF NOT EXISTS ix_relations_target ON relations(target_id);
CREATE INDEX IF NOT EXISTS ix_relations_type   ON relations(relation_type);
```

If dedupe would remove rows, log the count to `schema_migrations.description`
before deleting (the service does this in Python, inside the transaction).

### M4 — Create new tables

Run the `file_metadata`, `document_chunks`, `code_symbols`, `entity_embeddings`,
`file_hashes`, `index_state`, `scan_errors` DDL from §2.

### M5 — Create FTS and triggers

Run the `content_fts` DDL and the three triggers from §2.

### M6 — Backfill from `semantic_metadata.db` (optional, Python)

The legacy DB is attached read-only:

```python
conn.execute("ATTACH DATABASE ? AS legacy", (f"file:{legacy}?mode=ro",))
```

For each `legacy.documents` row that passes policy:

1. upsert a `file` entity (`canonical_path`, `path_hash`);
2. upsert `file_metadata` (size, mtime, hash, `index_status='content'`);
3. copy `legacy.chunks` into `document_chunks` (preserving `chunk_index`);
4. copy the hash into `file_hashes`;
5. **do not** migrate FAISS vectors; set `entity_embeddings.vector_id=-1` or
   defer to the Phase 4 rebuild.

Skip sensitive files and paths outside approved roots. The legacy DB is never
modified.

### M7 — Verify and stamp

```sql
PRAGMA integrity_check;
PRAGMA foreign_key_check;
INSERT INTO content_fts(content_fts) VALUES('integrity-check');

INSERT INTO schema_migrations(version, applied_at, description)
VALUES (1, strftime('%s','now'), 'pc knowledge graph v1');
PRAGMA user_version = 1;
```

Commit. If any check fails, `ROLLBACK`, restore the backup, and report.

### Migration ordering summary

```
M0 backup + integrity
M1 schema_migrations
M2 entities columns + indexes
M3 relations columns + dedupe + unique index
M4 new tables
M5 FTS + triggers
M6 legacy backfill (optional)
M7 verify + user_version=1
```

---

## 8. Rollback

### 8.1 Forward rollback (no backup)

```sql
DROP TRIGGER IF EXISTS document_chunks_au;
DROP TRIGGER IF EXISTS document_chunks_ad;
DROP TRIGGER IF EXISTS document_chunks_ai;
DROP TABLE IF EXISTS content_fts;

DROP TABLE IF EXISTS entity_embeddings;
DROP TABLE IF EXISTS code_symbols;
DROP TABLE IF EXISTS document_chunks;
DROP TABLE IF EXISTS file_hashes;
DROP TABLE IF EXISTS file_metadata;
DROP TABLE IF EXISTS scan_errors;
DROP TABLE IF EXISTS index_state;
DROP TABLE IF EXISTS schema_migrations;

DROP INDEX IF EXISTS ux_relations_edge;
ALTER TABLE relations DROP COLUMN extracted_at;
ALTER TABLE relations DROP COLUMN confidence;
ALTER TABLE relations DROP COLUMN method;
ALTER TABLE relations DROP COLUMN line;
ALTER TABLE relations DROP COLUMN source_entity_id;

DROP INDEX IF EXISTS ux_entities_path;
DROP INDEX IF EXISTS ix_entities_parent;
DROP INDEX IF EXISTS ix_entities_type;
DROP INDEX IF EXISTS ix_entities_hash;
ALTER TABLE entities DROP COLUMN path_hash;
ALTER TABLE entities DROP COLUMN canonical_path;
ALTER TABLE entities DROP COLUMN parent_id;
ALTER TABLE entities DROP COLUMN namespace;
ALTER TABLE entities DROP COLUMN updated_at;

PRAGMA user_version = 0;
```

`ALTER TABLE ... DROP COLUMN` requires SQLite ≥ 3.35; 3.53 is fine. It fails if
the column is indexed or referenced; drop indexes first (as above).

### 8.2 Restore rollback (preferred)

Stop the process, copy
`~/.openjarvis/backups/<utc>/knowledge_graph.db` over the live file, delete
`knowledge_graph.db-wal` / `-shm`, restart. The legacy `semantic_metadata.db` is
untouched throughout.

### 8.3 Feature flag

`[pc_intelligence.graph] enabled = false` makes the service refuse to open the
graph and makes tools fall back to the current live-walk behaviour. This is the
rollback for a code regression, independent of schema.

---

## 9. Retention and compaction

| Data | Retention |
|---|---|
| Deleted file: entity, metadata, chunks, symbols, embeddings, hashes | removed in the delete transaction (cascade) |
| `relations` with `source_entity_id` = changed file | removed before re-extraction, except `method='user'` |
| `scan_errors` | 30 days (configurable) |
| `index_state` | current values only |
| FAISS deleted vectors | compact when `deleted > max(1000, 20% of ntotal)` |
| Backups | keep the last 5 |

FAISS compaction: rebuild from `entity_embeddings` ordered by
`(entity_id, chunk_id)`, rewrite `vector_id`, replace the file atomically
(write `*.tmp`, `os.replace`).

---

## 10. Integrity and drift checks

Run after migration, after a crash, and on `jarvis doctor`:

```sql
-- 1. SQLite structural integrity
PRAGMA integrity_check;

-- 2. Foreign keys
PRAGMA foreign_key_check;

-- 3. FTS vs chunks
INSERT INTO content_fts(content_fts) VALUES('integrity-check');

-- 4. Orphan chunks (should be 0)
SELECT COUNT(*) FROM document_chunks c
LEFT JOIN entities e ON e.entity_id = c.entity_id
WHERE e.entity_id IS NULL;

-- 5. Orphan embeddings (should be 0)
SELECT COUNT(*) FROM entity_embeddings m
LEFT JOIN document_chunks c ON c.id = m.chunk_id
WHERE m.chunk_id IS NOT NULL AND c.id IS NULL;

-- 6. Path uniqueness
SELECT namespace, canonical_path, COUNT(*) FROM entities
WHERE canonical_path IS NOT NULL
GROUP BY namespace, canonical_path HAVING COUNT(*) > 1;

-- 7. Pending vectors (rebuild trigger)
SELECT COUNT(*) FROM entity_embeddings WHERE vector_id = -1;
```

If (3) fails, `INSERT INTO content_fts(content_fts) VALUES('rebuild');`.
If (4)/(5) are non-zero, run the repair transaction (delete orphans) and log it.
If (7) is non-zero, rebuild the FAISS index from SQLite.

---

## 11. Capacity estimates

For 200k entities, 500k edges, 100k chunks, 384-dim float32:

| Table/index | Estimated size |
|---|---:|
| `entities` + indexes | 45–70 MB |
| `file_metadata` | 15–25 MB |
| `relations` + indexes | 70–110 MB |
| `document_chunks` | 90–140 MB |
| `content_fts` | 30–50 MB |
| `code_symbols` | 10–25 MB |
| `entity_embeddings` | 15–25 MB |
| `file_hashes` | 10–20 MB |
| FAISS | ~147 MB |
| **Total** | **~430–610 MB** |

Estimates only; replaced by measured values in Phase 10.

---

## 12. Operational notes

- Open read connections with `file:...?mode=ro&immutable=0` where writes are not
  needed; use a separate write connection for the scanner.
- Set `PRAGMA cache_size = -32000` (32 MB) for the scanner connection to bound
  memory.
- Never run `VACUUM` during a scan; run it after a large delete, offline.
- `ANALYZE` after the initial scan so the planner uses the indexes.
- Do not store file contents in `properties`; use `document_chunks`.
- Do not expose this DB through `knowledge_sql` or any generic SQL tool.

---

## 13. Validation transcript

The DDL in §2 (minus `PRAGMA user_version`) was executed against a throwaway
database at `%TEMP%\pc_graph_validate_*\graph.db` with a five-node sample graph,
two chunks, one symbol, two edges, and one embedding. Actual output:

```text
== FTS5 keyword search: authentication ==
  ('file:auth', 'C:\\Users\\godof\\Desktop\\web3task\\src\\auth.ts',
   'export function login(user, password) { /* [authentication] */ }')

== Recursive CTE: descendants of drive:c ==
  ('drive:c', 0)
  ('dir:desktop', 1)
  ('project:web3task', 2)
  ('file:auth', 3)
  ('file:server', 3)

== Recursive CTE: IMPORTS closure from file:server (depth 2) ==
  ('file:auth', 1)

== Edge dedupe: insert same IMPORTS edge again ==
  rejected as expected: UNIQUE constraint failed:
  relations.source_id, relations.target_id, relations.relation_type

== Path uniqueness: duplicate canonical_path ==
  rejected as expected: UNIQUE constraint failed:
  entities.namespace, entities.canonical_path

== Cascade delete file:auth ==
  chunks left: 1
  embeddings left: 0
  relations touching file:auth: 0
  FTS hits for authentication: 0

== Integrity checks ==
  integrity_check: ok
  foreign_key_check: []
  user_version: 0
```

Notes:

- `chunks left: 1` is correct: the deleted file's chunk was removed, the other
  file's chunk remained.
- `FTS hits: 0` proves the delete trigger kept the external-content index in
  sync.
- `user_version: 0` is expected because the validation script intentionally did
  not stamp the version; M7 sets it to `1`.
- The validation DB was 160 KB.

Reproduce with:

```powershell
uv run python "$env:LOCALAPPDATA\Temp\opencode\validate_graph_schema.py"
```

---

## 14. What this schema deliberately does not do

- No raw SQL tool exposure.
- No full-text index on `properties` JSON.
- No per-chunk embeddings table separate from `entity_embeddings` (avoids a
  third copy of the mapping).
- No soft-delete tombstones for files; deletion is explicit and cascading, with
  backups for recovery.
- No graph server, no triggers that call out to Python, no extensions.
