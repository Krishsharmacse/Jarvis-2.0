# SYSTEM_KNOWLEDGE_GRAPH_ARCHITECTURE.md

> Phase 1 deliverable — design of the system-wide knowledge graph for PC
> Intelligence. Design only: no production code or production database was
> modified. The companion DDL and migration plan are in
> `GRAPH_DATABASE_SCHEMA.md`.

## 1. Purpose

Give OpenJarvis a **persistent, queryable model of the machine** so that
questions about files, folders, projects, source code, documents and system
structure are answered from an index instead of by walking the disk on every
turn.

The graph must:

- represent every accessible file and folder as a metadata entity;
- selectively extract content from useful, non-sensitive file types;
- relate files to projects, symbols, packages, documents, APIs and config;
- support keyword, semantic and graph retrieval, fused and ranked;
- update incrementally and survive restarts;
- enforce one central security policy;
- run on a CPU-only Windows laptop with limited RAM.

Non-goals: replacing the filesystem, indexing every byte, running a graph
server, or building a second chatbot.

---

## 2. Design principles

| # | Principle | Consequence |
|---|---|---|
| P1 | **SQLite is the source of truth.** | FTS5 and FAISS are derived indexes; both can be rebuilt from SQLite. |
| P2 | **Metadata first, content selectively.** | Every allowed entry gets a metadata row; only supported, non-sensitive, size-bounded files get chunks and vectors. |
| P3 | **One graph, one FTS, one vector index.** | Extend the existing graph DB; do not add a fourth retrieval stack. |
| P4 | **Bounded by construction.** | Every traversal has depth, row, time and byte limits; partial results are explicit. |
| P5 | **Provenance on every edge.** | Source entity, line, extraction method, confidence, timestamp. |
| P6 | **Fail closed.** | Unknown path, failed canonicalization, or missing approval ⇒ deny. |
| P7 | **Derived state is disposable.** | Deleting the FAISS file must lose nothing that SQLite cannot rebuild. |
| P8 | **Lazy heavy dependencies.** | No embedding model load for metadata-only queries; no pandas for a directory listing. |
| P9 | **Reuse before building.** | Existing `is_sensitive_file`, `InjectionScanner`, `AuditLogger`, RRF, embedder ABC, document parsers. |
| P10 | **Reconciliation, not notification-only.** | Periodic diff is the correctness mechanism; OS notifications are an optimization. |

---

## 3. System context

```
                         ┌──────────────────────────────────────────┐
                         │              jarvis ask                  │
                         │         orchestrator + tools             │
                         └───────────────────┬──────────────────────┘
                                             │ tool call
              ┌──────────────────────────────┼──────────────────────────────┐
              │                              │                              │
      ┌───────▼────────┐          ┌──────────▼─────────┐          ┌─────────▼────────┐
      │  Discovery     │          │  Retrieval          │          │  Existing tools  │
      │  (scanner)     │          │  (pipeline)         │          │  (fs/project/    │
      │                │          │                     │          │   document/mon)  │
      └───────┬────────┘          └──────────┬──────────┘          └─────────┬────────┘
              │                              │                              │
              │ writes                       │ reads                        │ reads
              ▼                              ▼                              ▼
      ┌───────────────────────────────────────────────────────────────────────────┐
      │                         PCPolicy (central security)                       │
      │  canonicalize · allowed roots · reparse check · size · sensitivity ·      │
      │  injection scan · redaction · approval · audit                            │
      └───────────────────────────────────┬───────────────────────────────────────┘
                                          │
      ┌───────────────────────────────────▼───────────────────────────────────────┐
      │                     GraphStore (typed API, one writer)                     │
      │                                                                            │
      │   SQLite  ~/.openjarvis/knowledge_graph.db                                 │
      │     entities · relations · file_metadata · document_chunks · code_symbols  │
      │     file_hashes · index_state · scan_errors · schema_migrations            │
      │     content_fts (FTS5, external content)                                   │
      │     entity_embeddings (vector_id mapping)                                  │
      │                                                                            │
      │   FAISS  ~/.openjarvis/pc_vectors.faiss   (derived, rebuildable)           │
      └───────────────────────────────────────────────────────────────────────────┘
```

The graph is **not** an agent tool. Agents see the existing simple tools; those
tools call the graph internally. This keeps the public tool surface predictable
and prevents the model from issuing raw graph or SQL operations.

---

## 4. Components

| Component | Path (planned) | Responsibility |
|---|---|---|
| `schema` | `pc_intelligence/graph/schema.py` | DDL, versioning, migrations, integrity checks |
| `GraphStore` | `pc_intelligence/graph/store.py` | Typed CRUD + traversal + transactions |
| `models` | `pc_intelligence/graph/models.py` | `Entity`, `Relationship`, `FileMetadata`, `Chunk`, `Symbol` |
| `scanner` | `pc_intelligence/graph/scanner.py` | Bounded discovery, tiered extraction, checkpoints |
| `roots` | `pc_intelligence/graph/roots.py` | Approved-root resolution |
| `FtsIndex` | `pc_intelligence/retrieval/fts.py` | FTS5 query/insert/delete, snippets |
| `VectorIndex` | `pc_intelligence/retrieval/vectors.py` | FAISS lifecycle + `vector_id` mapping |
| `Embedder` | reuse `tools/storage/embeddings.py` | Lazy, batched embeddings |
| `HybridRetriever` | `pc_intelligence/retrieval/hybrid.py` | RRF fusion + freshness/confidence |
| `Pipeline` | `pc_intelligence/retrieval/pipeline.py` | Query understanding → evidence |
| `PCPolicy` | `pc_intelligence/security/policy.py` | Single authorization boundary |
| `audit` | `pc_intelligence/security/audit.py` | `PC_ACCESS` events via `AuditLogger` |

Existing components reused unchanged:

- `security/file_policy.py::is_sensitive_file`
- `security/injection_scanner.py::InjectionScanner`
- `security/scanner.py::{SecretScanner, PIIScanner}`
- `security/audit.py::AuditLogger`
- `security/capabilities.py::CapabilityPolicy`
- `tools/storage/hybrid.py::reciprocal_rank_fusion`
- `tools/storage/embeddings.py::{Embedder, OllamaEmbedder}`
- `pc_intelligence/tools/document.py::{_parse_document, _detect_language}`
- `pc_intelligence/tools/monitoring.py` (8 tools, unchanged)

---

## 5. Data model overview

Nine logical tables plus one FTS virtual table and one migrations table.

| Table | Grain | Purpose |
|---|---|---|
| `entities` | one row per node | drives, dirs, files, projects, modules, classes, functions, packages, documents, APIs, config refs |
| `relations` | one row per edge | CONTAINS, BELONGS_TO, IMPORTS, CALLS, DEFINES, DEPENDS_ON, REFERENCES, USES, CONNECTS_TO, MENTIONS, DOCUMENTS, CONFIGURES |
| `file_metadata` | 1:1 with file/dir entity | size, timestamps, hash, index/access/extraction status |
| `document_chunks` | 1:N per file | the only copy of extracted text, with offsets and line ranges |
| `content_fts` | FTS5 over chunks | keyword/phrase search, BM25 ranking, snippets |
| `code_symbols` | 1:N per file | classes/functions/methods/APIs/config refs |
| `entity_embeddings` | 1:N per chunk/entity | model metadata + authoritative FAISS `vector_id` |
| `file_hashes` | 1:1 per file | quick hash + full hash for incremental scans |
| `index_state` | key/value | schema version, scan cursor, last run, model version |
| `scan_errors` | one row per error | permission/OS/extraction failures, never fatal |
| `schema_migrations` | one row per migration | applied version + timestamp |

`content_fts` is an **external-content** FTS5 table over `document_chunks`: text
is stored once, and triggers keep the index in sync. `entity_embeddings` stores
the FAISS row (`vector_id`) so retrieval never assumes
`faiss_row == sqlite_id` (the current bug, `D-02`).

Full DDL: `GRAPH_DATABASE_SCHEMA.md`.

---

## 6. Identity and naming

### 6.1 Entity IDs

| Entity | ID scheme | Stable across |
|---|---|---|
| Drive | `drive:<letter>` | always |
| Directory / file | `file:<sha1(namespace + canonical_path)[:20]>` | rename? **no** |
| Project | `project:<sha1(canonical_root)[:20]>` | root move? no |
| Symbol | `symbol:<file_id>:<sha1(qualified_name + start_line)[:12]>` | edits above the symbol? no |
| Document | `doc:<file_id>` | file identity |
| Package | `pkg:<ecosystem>:<name>` | always |
| API | `api:<method>:<route>` | route changes? no |

Path-derived IDs are stable while the path is stable. **Rename handling does not
change the ID**: the scanner detects `(size, mtime, quick_hash)` at a new path,
matches the old entity, and updates `canonical_path` / `path_hash` in place.
A content-hash-only identity was rejected because two identical files are two
distinct filesystem objects.

`namespace` separates `pc` (filesystem graph) from `agent` (the existing
`kg_*` memory graph) so queries never mix domains.

### 6.2 Canonical paths

- `canonical_path` = `Path.resolve(strict=False)` result, then
  `os.path.normcase` on Windows for comparison; store the original case for
  display in `name`/`properties`.
- `path_hash` = SHA1 of the normalized path, indexed for O(1) lookup.
- Unique index `(namespace, canonical_path)` prevents duplicate entities.
- Symlinks/junctions are **not** followed during discovery; the resolved target
  is recorded in `properties.link_target` for diagnostics only.

---

## 7. Relationship vocabulary and provenance

| Relation | From → To | Meaning |
|---|---|---|
| `CONTAINS` | drive/dir/project → dir/file | containment (also `entities.parent_id`) |
| `BELONGS_TO` | file → project | ownership when not direct containment |
| `IMPORTS` | file/module → file/module/package | import/require/use |
| `CALLS` | function/method → function/method | static call edge |
| `DEFINES` | file/module → class/function | symbol definition |
| `DEPENDS_ON` | project/module → package | dependency manifest edge |
| `REFERENCES` | file → file/symbol/config | textual or type reference |
| `USES` | project/file → API/db/config | usage edge |
| `CONNECTS_TO` | service → db/api | runtime topology |
| `MENTIONS` | document → entity/concept | extracted mention |
| `DOCUMENTS` | document → file/project/api | documentation edge |
| `CONFIGURES` | config file → service/project | configuration edge |

Every edge carries:

```text
source_entity_id  -- the file/entity that produced the evidence (FK, nullable)
line              -- 1-based line where the evidence was found
method            -- "ast" | "regex-import" | "manifest" | "heuristic" | "user"
confidence        -- 0.0 .. 1.0
extracted_at      -- epoch seconds
properties        -- JSON for extractor-specific detail
```

Rules:

- `confidence >= 0.8` for parser/AST/manifest evidence; `0.5–0.8` for regex;
  `< 0.5` for heuristics. Ranking uses confidence; UI can filter.
- An edge is unique on `(source_id, target_id, relation_type)`; re-extraction
  updates weight/confidence/provenance instead of inserting a duplicate.
- Stale edges are removed by `source_entity_id` when that file is re-indexed:
  `DELETE FROM relations WHERE source_entity_id = ? AND method != 'user'`.
- User-asserted edges (`method='user'`) are never auto-deleted.

---

## 8. Ingestion lifecycle

### 8.1 Scan

```
resolve approved roots
  └─ for each root (bounded, cancellable):
       os.scandir (follow_symlinks=False)
         ├─ policy.authorize(READ/INDEX, entry)
         │     ├─ deny → scan_errors (type=policy_denied); no content
         │     └─ allow
         ├─ upsert entity + file_metadata (metadata tier)
         ├─ if content tier:
         │     ├─ quick_hash = size + mtime + first/last 64 KiB
         │     ├─ if unchanged → skip
         │     ├─ extract text (parser registry)
         │     ├─ injection scan + secret scan
         │     ├─ replace document_chunks (transaction)
         │     ├─ update content_fts via triggers
         │     ├─ enqueue embeddings (batch)
         │     └─ extract symbols + relations (best effort)
         └─ checkpoint index_state.scan_cursor every N entries
```

### 8.2 Per-file state machine

```
pending ──metadata──► metadata ──content──► content ──embed──► embedded
   │                     │                    │                  │
   └──── error ◄─────────┴────────────────────┴──────────────────┘
                              │
                        denied (policy)
```

`file_metadata.index_status` ∈ `{pending, metadata, content, embedded, error,
denied}`. A file can be `metadata` only (unsupported type, too large, denied
content) while still being discoverable by name.

### 8.3 Tiering policy

| Tier | Applies to | Stored |
|---|---|---|
| Metadata | every allowed entry | entity, parent, size, timestamps, extension |
| Content | supported text/code/docs, not sensitive, ≤ `max_index_file_bytes` | chunks + FTS |
| Embedded | content tier, embedding budget available | vectors + `entity_embeddings` |
| Denied | sensitive, outside roots, reparse escape | metadata only, `access_status='denied'`, no content |

Excluded trees (never descended): Windows, Program Files, ProgramData, AppData,
browser caches, `node_modules`, `.git`, `.venv`, `venv`, `build`, `dist`,
`__pycache__`, temp dirs, cloud placeholders, and configured extras.

---

## 9. Query paths

### 9.1 Metadata / exact

`find_file`, `find_folder`, `list_directory`, `get_file_metadata`,
`get_recent_files`, `find_large_files`, `find_duplicate_files`,
`get_directory_tree` query `entities` + `file_metadata` directly. Live `stat`
only to confirm freshness when `last_scanned` is older than the reconciliation
window.

### 9.2 Keyword

`content_fts MATCH ?` with `bm25()` ranking and `snippet()`. Phrase queries use
quoted syntax. Results join `document_chunks → entities` for the path.

### 9.3 Semantic

Embed the query, search FAISS for `k * 3`, map `vector_id → entity_embeddings →
document_chunks → entities`, filter by policy, return excerpts. If the vector
index is stale or missing, fall back to FTS and mark
`metadata.semantic_available=false`.

### 9.4 Graph

- Containment: recursive CTE on `parent_id` (bounded depth).
- Dependencies: recursive CTE on `relations` filtered by type (bounded depth,
  `UNION` to break cycles).
- Related files: in/out edges of a seed entity, ranked by edge type + confidence.

### 9.5 Hybrid pipeline

```
query
  → query understanding (project/entity hints, exact vs conceptual)
  → candidates: FTS top-N, semantic top-N (if warm), graph neighbors
  → merge by entity_id
  → RRF fuse (w_fts, w_sem, w_graph)
  → adjust: freshness, source confidence, path proximity to project
  → policy re-check each excerpt
  → evidence list: path, excerpt, entity_id, score, method, relationships
```

Ranking weights live in `[pc_intelligence.retrieval]` and are evaluated on a
labeled fixture set (Phase 5/10). Semantic similarity alone is never treated as
correctness.

---

## 10. Consistency and concurrency

- **WAL mode**, `busy_timeout=5000`, `synchronous=NORMAL`.
- One writer: the scanner/indexer process holds the write connection. Tools
  open read-only connections (`mode=ro`) where possible.
- Every multi-row mutation is a single transaction (`BEGIN IMMEDIATE`).
- `PRAGMA foreign_keys=ON` on every connection.
- FTS is updated by triggers inside the same transaction as chunk writes.
- FAISS is **not** transactional with SQLite. Order of operations:
  1. write chunks + `entity_embeddings` rows with `vector_id = -1` (pending);
  2. add vectors to FAISS;
  3. update `vector_id` to the returned positions;
  4. commit.
  A crash between 2 and 3 leaves `vector_id=-1` rows; the next start reconciles
  by rebuilding the vector index from SQLite.
- A rebuild is deterministic: order chunks by `(entity_id, chunk_index)` and
  assign `vector_id` sequentially.

---

## 11. Security boundary

All graph access goes through `PCPolicy`:

- discovery calls `authorize(READ|INDEX, path)` before any `stat`/read;
- retrieval calls `authorize(READ, path)` before returning an excerpt;
- `index_directory` requires a one-time approval for the root;
- sensitive files are denied content and embeddings (`is_sensitive_file`);
- reparse points that resolve outside the root are denied;
- document text is scanned by `InjectionScanner` and wrapped as untrusted data;
- every decision emits a `PC_ACCESS` audit event (allowed/denied, op, path,
  reason, duration).

The graph itself stores paths and metadata, not secrets. A denied file may still
have a metadata entity (name/size) so `find_file` can report its existence
without exposing content; this is configurable (`store_denied_paths`).

Full threat model and findings: `SECURITY_AUDIT.md`.

---

## 12. Resource model

| Resource | Default | Enforcement |
|---|---|---|
| Concurrent scans | 1 | scanner lock in `index_state` |
| Files per batch | 200 | checkpoint boundary |
| Max file size (read) | 32 MiB | policy |
| Max file size (index) | 8 MiB | policy |
| Max extract time | 10 s/file | parser deadline |
| Embedding batch | 32 | embedder |
| Graph depth | 3 | every CTE |
| Results | 50 | every query |
| Context chars | 12,000 | pipeline |
| Scan duration | 120 s | cooperative cancel |
| RSS ceiling | 1,500 MB | soft check + abort |

When a limit is hit, return partial results with `metadata.truncated=true` and a
warning; never report "not found" for an incomplete scan.

No embedding model is loaded for metadata-only queries. FAISS and the embedder
are module-level singletons, released on idle if configured.

---

## 13. Failure and recovery

| Failure | Behaviour |
|---|---|
| Permission denied | record `scan_errors`, continue |
| Missing file during scan | mark `access_status='missing'`, continue |
| Corrupt file | `extraction_status='error'`, record message, continue |
| Parser crash | caught per file; error recorded |
| DB locked | retry with `busy_timeout`; surface a typed error after timeout |
| DB corrupt | `integrity_check`; restore latest backup; never silently recreate |
| Interrupted scan | resume from `index_state.scan_cursor` |
| Interrupted embedding | `vector_id=-1` rows rebuilt on next start |
| Model changed | `entity_embeddings.model` mismatch ⇒ full re-embed (explicit) |
| FAISS file missing | rebuild from SQLite |
| Schema newer than code | refuse to open; instruct upgrade |

Backups: before every migration and before a full rebuild, copy the DB to
`~/.openjarvis/backups/<timestamp>/`.

---

## 14. Non-goals

- No graph database server, no Cypher, no Gremlin.
- No indexing of binary/media content beyond metadata.
- No continuous background embedding; embedding is batch/on-demand.
- No cross-machine sync.
- No replacement of `connectors/store.py` (email/message knowledge) or
  `memory.db` (agent memory). The PC graph is a separate namespace.
- No new public tool per graph operation.

---

## 15. Architecture decision records

| ADR | Decision | Alternatives rejected | Why |
|---|---|---|---|
| ADR-1 | One graph DB, extend `knowledge_graph.db` | new `pc_graph.db` | avoids duplicate `entities`/`relations`; DB is unused today |
| ADR-2 | External-content FTS5 over `document_chunks` | standalone FTS duplicating text; contentless FTS | text stored once; snippets work; triggers keep sync |
| ADR-3 | FAISS is derived; `vector_id` in SQLite | FAISS as source of truth; id==row assumption | fixes D-02; rebuildable |
| ADR-4 | Typed `GraphStore` API | exposing SQL to the model | security; predictable tools |
| ADR-5 | Reconciliation + checkpoints | notification-only indexing | reliable after crashes/restarts |
| ADR-6 | Policy-first discovery | index then filter | prevents secret ingestion |
| ADR-7 | Path-derived entity IDs + rename reconciliation | content-hash IDs | identical files are distinct objects |

---

## 16. Capacity estimates (order of magnitude, not measured)

For ~200k entities, ~500k edges, ~100k chunks, 384-dim float32:

| Store | Estimate |
|---|---|
| `entities` + `file_metadata` | 60–100 MB |
| `relations` | 60–90 MB |
| `document_chunks` + FTS | 120–180 MB |
| `entity_embeddings` | 15–25 MB |
| FAISS (`100k × 384 × 4 B`) | ~147 MB |
| **Total** | **~400–550 MB** |

These are estimates to be replaced by measured values in
`PERFORMANCE_BENCHMARKS.md` (Phase 10).

---

## 17. Open questions for Phase 2

1. Embedding backend after the Phase 4 benchmark (ONNX MiniLM vs Ollama
   `nomic-embed-text`).
2. Whether to store denied-file paths at all (`store_denied_paths`).
3. Whether symbol extraction is limited to Python/TS/JS initially (recommended)
   or expanded to all supported languages.
4. Retention: how long to keep `scan_errors` and stale `document_chunks` for
   deleted files (recommended 30 days for errors, immediate for content).
5. Whether to expose a read-only `graph_stats` in `get_index_stats` only, or a
   separate tool (recommended: fold into `get_index_stats`).
