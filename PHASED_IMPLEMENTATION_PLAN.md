# PHASED_IMPLEMENTATION_PLAN.md

> Phase 0 deliverable. Execution plan for turning the existing PC Intelligence
> tool bundle into a bounded, indexed, graph-aware retrieval system **without
> rewriting it**.
>
> Status: **Phase 0 complete. No source code changed. Awaiting approval to start
> Phase 1.**

## 0. Guiding constraints

- SQLite is the source of truth. No Neo4j, Elasticsearch, Redis, or server.
- Reuse the existing security package, document parsers, RRF, embedder
  abstraction, and tool registry.
- One graph DB, one FTS index, one vector index. No fourth retrieval stack.
- Metadata-first discovery; selective content extraction; never embed every file.
- Read-only by default; writes/deletes/execution require approval.
- CPU-only, i5-1135G7 / 20 GB RAM. No model load for metadata-only queries.
- Every phase ends with tests, a written pass/fail report, and a git checkpoint.
- Stop and wait for approval between phases.

---

## 1. Phase 0 — Repository audit (DONE)

Deliverables written:

- `CURRENT_ARCHITECTURE.md`
- `IMPLEMENTATION_GAP_ANALYSIS.md`
- `SECURITY_AUDIT.md`
- `PHASED_IMPLEMENTATION_PLAN.md` (this file)

Key facts established:

- 32 PC tools (not 27), 88 registered tools total.
- Zero tests under `tests/pc_intelligence/`.
- `semantic_metadata.db` exists but has no FAISS index; the embedder is broken.
- `knowledge_graph.db` does not exist.
- Existing storage tests: 268 passed, 7 failed, 8 skipped, 1 collection error.
- Critical security gaps S-01 … S-07.

**Phase 0 checkpoint (recommended, needs approval):**

```powershell
# remove scratch artefacts
Remove-Item check_trace.py, check_trace2.py, fix_filesystem.py, fix_other_tools.py
git add -A
git commit -m "chore(pc-intelligence): baseline before knowledge-graph work"
git tag pc-intelligence-baseline
```

---

## 2. Phase 1 — Design the graph (design only)

**Goal.** Produce `SYSTEM_KNOWLEDGE_GRAPH_ARCHITECTURE.md` and
`GRAPH_DATABASE_SCHEMA.md`, plus a migration/rollback plan. No code.

**Design decisions to confirm:**

1. **One graph DB.** Extend `~/.openjarvis/knowledge_graph.db`; do not create a
   second graph. Add a `namespace` column (`pc` | `agent`).
2. **Node identity.** `entity_id = "<type>:<sha1(canonical_path)>"` for
   filesystem nodes; content-addressed IDs for symbols
   (`symbol:<file_id>:<qualified_name>:<line>`).
3. **Provenance.** Every relationship row carries `source_entity_id`, `line`,
   `method`, `confidence`, `extracted_at`.
4. **Chunk text lives once.** `document_chunks` is the source; `content_fts` is
   an external-content FTS5 index over it; `entity_embeddings` points at chunk
   rows and a FAISS vector id.
5. **FAISS is derived.** `entity_embeddings.vector_id` is the authoritative
   mapping; the FAISS file can be rebuilt from SQLite.

**Proposed schema (sketch):**

```sql
-- existing, migrated
entities(
  entity_id TEXT PRIMARY KEY,
  entity_type TEXT NOT NULL,
  name TEXT NOT NULL,
  properties TEXT NOT NULL DEFAULT '{}',
  created_at REAL,
  namespace TEXT NOT NULL DEFAULT 'pc',
  parent_id TEXT REFERENCES entities(entity_id),
  canonical_path TEXT,
  path_hash TEXT,
  updated_at REAL
);
CREATE UNIQUE INDEX ux_entities_path ON entities(namespace, canonical_path)
  WHERE canonical_path IS NOT NULL;

relations(
  id INTEGER PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  target_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  relation_type TEXT NOT NULL,
  weight REAL DEFAULT 1.0,
  properties TEXT DEFAULT '{}',
  created_at REAL,
  source_entity_id TEXT,
  line INTEGER,
  method TEXT,
  confidence REAL DEFAULT 1.0,
  extracted_at REAL
);
CREATE UNIQUE INDEX ux_relations_edge
  ON relations(source_id, target_id, relation_type);

file_metadata(
  entity_id TEXT PRIMARY KEY REFERENCES entities(entity_id) ON DELETE CASCADE,
  size_bytes INTEGER, ext TEXT, mime TEXT,
  created_at REAL, modified_at REAL, accessed_at REAL,
  content_hash TEXT, hash_algo TEXT DEFAULT 'sha256',
  index_status TEXT DEFAULT 'pending',   -- pending|metadata|content|embedded|error
  access_status TEXT DEFAULT 'ok',       -- ok|denied|missing
  extraction_status TEXT DEFAULT 'none', -- none|ok|unsupported|error
  last_scanned REAL, last_indexed REAL
);

document_chunks(
  id INTEGER PRIMARY KEY,
  entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL,
  text TEXT NOT NULL,
  start_char INTEGER, end_char INTEGER,
  start_line INTEGER, end_line INTEGER,
  token_count INTEGER,
  content_hash TEXT,
  UNIQUE(entity_id, chunk_index)
);

CREATE VIRTUAL TABLE content_fts USING fts5(
  text, title, path,
  content='document_chunks', content_rowid='id',
  tokenize='porter unicode61'
);
-- + AFTER INSERT/DELETE/UPDATE triggers (copy connectors/store.py:81-98)

code_symbols(
  id INTEGER PRIMARY KEY,
  entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  symbol_type TEXT NOT NULL,      -- module|class|function|method|api|config_ref
  name TEXT NOT NULL, qualified_name TEXT,
  start_line INTEGER, end_line INTEGER,
  signature TEXT, language TEXT,
  UNIQUE(entity_id, qualified_name, start_line)
);

entity_embeddings(
  id INTEGER PRIMARY KEY,
  entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  chunk_id INTEGER REFERENCES document_chunks(id) ON DELETE CASCADE,
  vector_id INTEGER NOT NULL,      -- FAISS row
  model TEXT NOT NULL, dim INTEGER NOT NULL,
  model_version TEXT NOT NULL DEFAULT '',
  created_at REAL,
  UNIQUE(chunk_id, model)
);

file_hashes(
  entity_id TEXT PRIMARY KEY REFERENCES entities(entity_id) ON DELETE CASCADE,
  size_bytes INTEGER, mtime REAL,
  quick_hash TEXT, content_hash TEXT,
  hash_algo TEXT DEFAULT 'sha256', hashed_at REAL
);

index_state(
  key TEXT PRIMARY KEY,
  value TEXT,
  updated_at REAL
);  -- schema_version, last_scan_started, last_scan_finished, scan_cursor, ...

scan_errors(
  id INTEGER PRIMARY KEY,
  root TEXT, path TEXT, error_type TEXT, message TEXT,
  occurred_at REAL, scan_id TEXT
);

schema_migrations(
  version INTEGER PRIMARY KEY, applied_at REAL, description TEXT
);
```

Indexes: `entities(parent_id)`, `entities(entity_type)`, `entities(namespace,
path_hash)`, `relations(source_id)`, `relations(target_id)`,
`relations(relation_type)`, `file_metadata(index_status)`,
`document_chunks(entity_id)`, `code_symbols(name)`, `code_symbols(entity_id)`,
`entity_embeddings(entity_id)`, `scan_errors(scan_id)`.

**Migration plan:** M1–M7 as in `IMPLEMENTATION_GAP_ANALYSIS.md §3.2`. Each step
is idempotent, wrapped in `BEGIN IMMEDIATE`, preceded by a timestamped backup in
`~/.openjarvis/backups/`, and verified with `PRAGMA integrity_check` +
`foreign_key_check`. Rollback is a documented reverse migration plus backup
restore.

**Tests:** schema creation on an empty temp DB; migration from a DB with the old
`entities`/`relations` shape; idempotent re-run; rollback; integrity check.

**Stop gate:** architecture + schema docs reviewed and approved before any DDL is
executed against the real DB.

---

## 3. Phase 2 — Graph service

**New package:** `src/openjarvis/pc_intelligence/graph/`

```
graph/
├── __init__.py
├── schema.py        # DDL, migrations, versioning
├── store.py         # GraphStore: typed query API
├── models.py        # Entity, Relationship, FileMetadata, Chunk, Symbol dataclasses
└── errors.py
```

**Extend, don't fork:** `tools/storage/knowledge_graph.py` keeps its public
`Entity`/`Relation`/`KnowledgeGraphMemory` API for `kg_*` tools; the new
`GraphStore` opens the same DB file and owns the extended schema. A thin adapter
keeps `KnowledgeGraphMemory` working (it ignores new columns).

**API (typed, no raw SQL exposed):**

```python
find_file_entity(path) -> Entity | None
find_folder_entity(path) -> Entity | None
upsert_entity(entity, *, namespace="pc") -> str
upsert_relationship(rel) -> None
get_children(entity_id, *, limit=...) -> list[Entity]
get_parent(entity_id) -> Entity | None
get_related_entities(entity_id, *, relation_types=None, direction="both", limit=...) -> list[Entity]
traverse_graph(entity_id, *, max_depth=2, relation_types=None, limit=...) -> GraphResult
get_project_graph(project_id, *, max_depth=3) -> GraphResult
get_dependencies(entity_id, *, transitive=False, max_depth=3) -> list[Entity]
find_related_files(query, entity_id=None, *, limit=20) -> list[RelatedFile]
get_graph_statistics() -> dict
delete_entity(entity_id, *, cascade=True) -> bool
rename_entity(entity_id, new_path) -> None
begin_scan()/finish_scan()/record_scan_error()
```

**Correctness requirements:**

- `INSERT ... ON CONFLICT DO UPDATE` (preserve `created_at`, update `updated_at`).
- Unique edge index; `upsert_relationship` is idempotent.
- Rename: update `canonical_path`/`path_hash` in place; keep `entity_id` stable.
- Delete: cascade relationships, chunks, embeddings, metadata; enqueue vector
  compaction.
- All multi-row writes in one transaction; `PRAGMA foreign_keys=ON`; WAL mode.
- Recursive CTEs with `max_depth` and `LIMIT`; never unbounded.
- Corruption handling: catch `sqlite3.DatabaseError`, run `integrity_check`, and
  surface a typed `GraphCorruptionError`; never silently recreate.

**Tests** (`tests/pc_intelligence/test_graph_*.py`): insert, duplicate, update,
edge dedupe, 1-hop/3-hop traversal, depth limit, rename, delete cascade, rollback
on failure, reopen after restart, integrity check, concurrent readers.

**Acceptance:** all Phase 2 tests pass on a temp DB; existing `kg_*` tests still
pass; no data loss on migration.

**Rollback:** drop new tables/indexes; restore backup; code behind a feature flag
(`pc_intelligence.graph.enabled = false`).

---

## 4. Phase 3 — Bounded system-wide discovery

**New:** `graph/scanner.py`, `graph/policy_bridge.py` (thin adapter to the
security policy), `graph/roots.py`.

**Sequence:**

1. **Policy skeleton first** (subset of Phase 6): `security/policy.py` with
   `Operation`, `Decision`, `authorize_read/search/index`. Discovery must not
   ship before this exists.
2. Enumerate drives (`GetLogicalDrives` via `ctypes` or `psutil.disk_partitions`)
   but **do not scan them by default**.
3. Roots = `project_scan_dirs` ∩ `security.allowed_dirs` ∩
   `pc_intelligence.security.allowed_roots`. Empty intersection → scan nothing
   and report why.
4. Walk with `os.scandir()` (not `rglob`), `follow_symlinks=False`, reparse-point
   skip, cycle guard via `(st_dev, st_ino)`, per-root depth/time/file budgets.
5. Tiered indexing:
   - **metadata** for every allowed entry;
   - **content** only for supported, non-sensitive, ≤ `max_index_bytes`;
   - **skip** Windows/Program Files/AppData/caches/node_modules/.git/.venv/
     build/dist/temp/cloud placeholders.
6. Record `scan_errors` (permission, missing, too large, unsupported, reparse).
7. Checkpoint cursor in `index_state` after every N entries; resumable.
8. Cooperative cancellation via a `threading.Event` + deadline.

**Tests:** temp tree with nested/empty/large/hidden/unsupported files, permission
denied, symlink, junction, duplicate, rename, delete; assert excluded roots are
not visited; assert partial results carry a `truncated` flag.

**Acceptance:** metadata for 100% of allowed entries; zero content reads for
sensitive/oversized files; scan of a 2,000-file tree completes within the budget;
cancellation leaves a resumable checkpoint.

**Rollback:** disable `indexing_service_enabled`; scanner writes only to the graph
DB; delete `namespace='pc'` rows.

---

## 5. Phase 4 — FTS5 + embeddings + FAISS + hybrid

### 4A. FTS5

- Create `content_fts` over `document_chunks` with triggers (pattern from
  `connectors/store.py:69-98`).
- Populate only from policy-approved chunks.
- Query with `MATCH`, `bm25()` ranking, phrase support, `snippet()`.
- Incremental: replace chunks for one `entity_id` in a transaction; triggers keep
  FTS in sync; delete stale rows.

### 4B. Embeddings (decision gate)

Benchmark on this laptop, then choose:

| Option | Pros | Cons |
|---|---|---|
| ONNX MiniLM-L6-v2 (384-d) via `onnxruntime` | small (~90 MB), fast on CPU, no torch | needs a one-time model export/download; tokenizer dependency |
| `sentence-transformers` MiniLM | existing abstraction | currently broken (huggingface-hub); pulls torch |
| Ollama `nomic-embed-text` (768-d) | no Python torch; server already running | extra model in RAM; HTTP per batch; 768-d index |

Plan: fix the `huggingface-hub` pin first (Phase 4 prerequisite), then benchmark
ONNX vs Ollama on 500 chunks. Default to ONNX if p95 batch latency and RSS are
lower; otherwise Ollama. Record the numbers in `PERFORMANCE_BENCHMARKS.md`.

Requirements: lazy load, `embedding_batch_size`, model name/version/dim stored in
`entity_embeddings`, never embed sensitive/binary/oversized content, release the
model on idle (optional).

### 4C. FAISS

- `IndexFlatIP` (cosine on normalized vectors), persisted.
- Authoritative mapping is `entity_embeddings.vector_id`; never assume
  `faiss_row == sqlite_id`.
- Delete: mark row deleted, remove from mapping; compact on threshold (rebuild
  from SQLite).
- Rebuild: read chunks + embeddings from SQLite, re-add in deterministic order,
  rewrite `vector_id`.
- One index handle per process (module-level, file lock).

### 4D. Hybrid retrieval

`pc_intelligence/retrieval/hybrid.py`:

```python
score = w_fts * rrf_fts + w_sem * rrf_sem + w_graph * graph_boost
        + w_fresh * freshness + w_conf * source_confidence
```

Reuse `tools/storage/hybrid.py::reciprocal_rank_fusion`. Configurable weights in
`[pc_intelligence.retrieval]`. Return path, excerpt, entity_id, score, method,
supporting relationships.

**Tests:** exact/partial filename, keyword, phrase, semantic, deleted doc, stale
index, model mismatch, rebuild equivalence, ranking with a labeled fixture set.

**Acceptance:** FTS and semantic each return correct results on fixtures; deleting
a file removes it from both; rebuilding FAISS from SQLite yields identical
top-k; no stale vector is returned.

---

## 6. Phase 5 — Graph-aware retrieval pipeline

**New:** `pc_intelligence/retrieval/pipeline.py`, `query_understanding.py`.

Pipeline:

1. Normalize query; detect project/entity hints (path, known project names,
   extensions, symbols).
2. Resolve candidate project(s) via `entities` (name/path) before any FS walk.
3. FTS5 keyword search (top N).
4. Semantic search if the query is conceptual (not an exact path) and the index
   is warm.
5. Graph expansion: `traverse_graph(max_depth=2)` over `IMPORTS`, `CALLS`,
   `DEPENDS_ON`, `REFERENCES`, `CONTAINS`.
6. Merge by `entity_id`; RRF fuse.
7. Rank with freshness + confidence + graph proximity.
8. Policy check every result (read authorization) before returning excerpts.
9. Return grounded evidence: path, excerpt, entity id, score, method,
   relationships.

Example target: *"Find where authentication is implemented in Web3Task and which
files depend on it"* → project entity → auth symbols/files → `IMPORTS`/`CALLS`
in-edges → excerpts.

**Tests:** fixture project with known imports/calls; assert the dependency chain;
assert depth bound; assert no full-disk walk (instrument `os.scandir` count).

**Acceptance:** answers the example query from the index with bounded live checks;
latency target recorded.

---

## 7. Phase 6 — Central security guardrails (completion)

Phase 3 introduced the policy skeleton. Phase 6 completes it:

- `pc_intelligence/security/policy.py`: all operations, fail-closed.
- `pc_intelligence/security/redaction.py`: reuse `SecretScanner`/`PIIScanner`.
- `pc_intelligence/security/injection.py`: reuse `InjectionScanner`; wrap file
  content in an untrusted-data envelope.
- `pc_intelligence/security/audit.py`: emit `PC_ACCESS` events via `AuditLogger`.
- Approval flow: WRITE/DELETE/EXECUTE require an explicit callback; absent →
  deny. `index_directory` requires one-time root approval.
- `shell_exec`: replace `lambda prompt: True` with a real prompt or `--yes`;
  add a read-only command mode for PC queries.
- Remove `.env*` from supported extensions; hard-deny sensitive files.
- Size/time/concurrency limits enforced in the policy, not per tool.

**Tests:** the full §6 table in `SECURITY_AUDIT.md`.

**Acceptance:** every PC tool calls `authorize`; static coverage test passes; all
security tests pass; no secret is indexed in the fixture tree.

---

## 8. Phase 7 — Incremental indexing

- `file_hashes`: quick hash (size + mtime + first/last 64 KB) then full SHA256
  only when the quick hash changes.
- Chunk-level diff: reuse unchanged chunks, embed only new/changed text.
- Rename detection: path missing + same `(size, mtime, hash)` elsewhere → update
  `canonical_path` in place.
- Deletion: reconciliation marks entities `missing`, removes FTS rows, queues
  vector compaction.
- Checkpoints: `index_state.scan_cursor`; resume after restart.
- Periodic reconciliation (default 15 min, configurable) — do **not** rely on
  notifications alone.
- Optional Windows `ReadDirectoryChangesW` watcher behind a flag; not required
  for acceptance.

**Tests:** change one line → one chunk re-embedded; rename → no re-embed; delete →
gone from FTS and search; interrupted scan resumes; restart resumes.

**Acceptance:** second scan of an unchanged 2,000-file tree re-embeds 0 chunks and
completes in a fraction of the initial time (record actual numbers).

---

## 9. Phase 8 — Integrate with existing tools

Upgrade, don't duplicate:

| Tool | Change |
|---|---|
| `find_file` | exact/partial filename from `entities` first; live walk only on miss |
| `find_folder` | same; remove `Path.home()` default |
| `search_files` | FTS5 first; live grep only when the file is not indexed |
| `list_directory` | read children from graph; live stat only for freshness |
| `get_file_metadata` | read `file_metadata`; hash on demand with a cap |
| `get_recent_files` | `ORDER BY modified_at` from `file_metadata` |
| `find_large_files` | `ORDER BY size_bytes` |
| `find_duplicate_files` | group by `content_hash` |
| `get_directory_tree` | recursive CTE |
| `detect_projects` | project entities from graph |
| `inspect_project` / deps / entry points | cached parse results + graph symbols |
| `read_document` | policy + cache parsed text |
| `search_documents` | FTS over indexed chunks |
| `semantic_search` | hybrid pipeline (FTS + semantic + graph) |
| `index_directory` | enqueue a bounded incremental scan, not a raw walk |
| `get_index_stats` | graph + FTS + vector stats |
| `rebuild_index` | rebuild FAISS from SQLite (not delete everything) |
| monitoring | unchanged; add optional cache |

No new public tools unless a query cannot be expressed. If needed, add
`find_related_files` only.

**Acceptance:** all existing tool tests (to be written in Phase 10) pass; the
four user examples work; no tool scans the home directory.

---

## 10. Phase 9 — Performance and resource guardrails

New config:

```toml
[pc_intelligence.limits]
max_concurrent_scans = 1
max_files_per_batch = 200
max_file_bytes = 33554432
max_index_file_bytes = 8388608
max_extract_seconds = 10
max_embed_batch = 32
max_graph_depth = 3
max_results = 50
max_context_chars = 12000
max_scan_seconds = 120
max_rss_mb = 1500
```

Behaviour:

- Enforce at the policy/scanner layer.
- Return partial results with `metadata.truncated = true` and a human-readable
  warning when a limit is hit — never silently report "not found".
- No model load for metadata-only queries; no background polling beyond the
  reconciliation timer.
- Release FAISS/embedder handles on idle.
- Cap pandas/openpyxl usage; prefer streaming for CSV.

**Tests:** limit reached → partial + warning; RSS ceiling; cancellation; no model
import for `find_file`.

---

## 11. Phase 10 — Tests and benchmarks

**Test tree:** `tests/pc_intelligence/`

```
conftest.py                 # temp roots, fixture projects, policy fixture
test_graph_store.py
test_graph_traversal.py
test_graph_migration.py
test_scanner.py
test_scanner_security.py
test_fts.py
test_embeddings.py
test_faiss_mapping.py
test_hybrid_ranking.py
test_pipeline.py
test_policy.py
test_injection.py
test_incremental.py
test_reliability.py
test_tools_integration.py
test_performance.py         # marked slow, opt-in
```

Coverage categories A–E from the brief, including the security table in
`SECURITY_AUDIT.md §6`.

**Benchmark protocol**

- Machine: `i5-1135G7`, 20 GB RAM, Windows 11, Python 3.11.15, SQLite 3.53.1.
- Dataset: generated temp tree (2,000 files / 200 dirs / mixed types / 10% large
  / 5% unsupported) + a metadata-only scan of the real project roots (no content).
- Metrics: initial scan, incremental scan, exact filename, FTS, semantic, hybrid,
  graph traversal, cold vs warm, RSS, CPU, DB size, FAISS size.
- Record exact commands, p50/p95, and the current live-walk baseline for
  comparison. No invented numbers; if a run fails, record the failure.

**Acceptance:** all non-performance tests pass; performance report contains real
measurements; pre-existing storage failures are either fixed or explicitly
excluded with justification.

---

## 12. Phase 11 — Documentation and acceptance

Write:

- `SYSTEM_KNOWLEDGE_GRAPH_ARCHITECTURE.md`
- `GRAPH_DATABASE_SCHEMA.md`
- `HYBRID_RETRIEVAL.md`
- `SECURITY_GUARDRAILS.md`
- `INDEXING_AND_RECOVERY.md`
- `PERFORMANCE_BENCHMARKS.md`
- `TESTING_REPORT.md`

Include diagrams, data flow, schema, config examples, troubleshooting, and a
limitations section.

Final acceptance traceability is in `IMPLEMENTATION_GAP_ANALYSIS.md §7`.

---

## 13. Sequencing risk and one recommended deviation

The brief orders security as Phase 6. Discovery (Phase 3) and indexing (Phase 4)
touch the filesystem and persist content, so shipping them before a policy layer
would create a window where the indexer can read secrets and escape roots.

**Recommendation:** implement the **policy skeleton** at the start of Phase 3
(`authorize_read/search/index`, canonicalization, sensitive-file deny, root
containment). Complete approvals, injection scanning, and audit in Phase 6. This
keeps the phase order but closes the dangerous window. If you prefer strict
ordering, Phase 3/4 must run with indexing disabled and only operate on a
synthetic temp tree until Phase 6 lands.

---

## 14. Decisions needed from you

| # | Decision | Recommended |
|---|---|---|
| 1 | Baseline commit + tag before Phase 1? | Yes |
| 2 | Graph DB: extend `knowledge_graph.db` or new `pc_graph.db`? | Extend (one graph) |
| 3 | Embedding backend after benchmark | ONNX MiniLM if faster/lower RSS, else Ollama |
| 4 | Default roots | `project_scan_dirs` ∩ `security.allowed_dirs`; no home fallback |
| 5 | `.env` handling | Hard deny, remove from supported extensions |
| 6 | CLI confirmation | Interactive prompt; `--yes` to opt in; deny when non-interactive |
| 7 | Policy skeleton in Phase 3? | Yes |
| 8 | Fix `huggingface-hub` / install `pytest` as Phase 0.5? | Yes (needed for Phase 4/10) |

---

## 15. Effort estimate (rough, not a commitment)

| Phase | Scope | Estimate |
|---|---|---|
| 0 | Audit + docs | done |
| 1 | Schema design + migration plan | 1 session |
| 2 | Graph service + tests | 2–3 sessions |
| 3 | Discovery + policy skeleton + tests | 2–3 sessions |
| 4 | FTS + embeddings + FAISS + hybrid + tests | 3–4 sessions |
| 5 | Graph-aware pipeline + tests | 2 sessions |
| 6 | Security completion + tests | 2 sessions |
| 7 | Incremental indexing + tests | 2 sessions |
| 8 | Tool integration + tests | 2–3 sessions |
| 9 | Limits + tests | 1 session |
| 10 | Full test suite + benchmarks | 2–3 sessions |
| 11 | Docs + acceptance report | 1–2 sessions |

A "session" is a focused working block, not a wall-clock guarantee; model latency
on this CPU is the dominant variable.

---

## 16. Phase 0 sign-off

- [x] Repository inspected end to end.
- [x] Actual tool count derived from source/runtime: **32**.
- [x] Existing DB structures documented.
- [x] Duplication and reuse map produced.
- [x] Security vulnerabilities identified with evidence.
- [x] Migration/rollback strategy drafted.
- [x] Phased plan with tests and stop gates written.
- [x] No source code modified.

**Awaiting approval to begin Phase 1 (design documents only).**
