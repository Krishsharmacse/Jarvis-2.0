# IMPLEMENTATION_GAP_ANALYSIS.md

> Phase 0 deliverable. Maps every requirement in the target architecture to the
> current implementation, states the gap precisely, and identifies the existing
> component to reuse. No code was modified to produce this document.

## 0. Verdict

The PC Intelligence package is a **working read-only tool bundle**, not a
knowledge system. It has no persistent metadata index, no graph, no keyword
index over file content, no incremental updates, and no policy layer. The
semantic index exists but is **incorrect under update** and currently **cannot
load its embedder** because of a dependency conflict.

What is genuinely reusable: the tool registry, the config model, the document
parsers, the monitoring tools, and — crucially — an existing security package
and several storage patterns (`FTS5 + triggers`, `RRF`, `Embedder` ABC).

---

## 1. Requirement → current state → gap

Legend: **P** = phase that closes it (see `PHASED_IMPLEMENTATION_PLAN.md`).

### 1.1 Metadata knowledge graph

| Requirement | Current | Gap | P |
|---|---|---|---|
| Entity per accessible file/folder | none persisted | no index at all | 2–3 |
| Entity types (drive/dir/file/project/module/class/function/package/document/API/db/config) | none | only free-form `entity_type` in an unused KG | 1–2 |
| Parent/child containment | none | no `parent_id`, no CTE traversal | 1–2 |
| Provenance on relationships (source file, line, method, confidence, timestamp) | none | `relations` has only `properties` JSON | 1–2 |
| Multi-hop traversal | one-hop `neighbors()` only | no recursive CTE, no depth bound | 2 |
| Rename/move handling | none | no path identity strategy | 2, 7 |
| Duplicate prevention | `INSERT OR REPLACE`; edges duplicate | no natural keys / unique index | 2 |
| Transaction safety / corruption recovery | each write auto-commits | no transactions, no integrity check | 2 |
| Graph statistics | `entity_count`, `relation_count` | no per-type / per-status stats | 2 |

### 1.2 System-wide discovery

| Requirement | Current | Gap | P |
|---|---|---|---|
| Discover accessible drives | none | no drive enumeration | 3 |
| Configured roots + approved extra roots | `project_scan_dirs`; filesystem tools default to `Path.home()` | two unrelated root sets; no approval model | 3, 6 |
| `os.scandir()` traversal | `Path.iterdir()` / `rglob()` | slower; no `DirEntry` caching | 3 |
| No symlink/junction escape | `.resolve()` only | no containment/reparse check | 3, 6 |
| Windows ACL respect | exceptions swallowed | errors not recorded | 3 |
| Cancellation | timeout flags only | no cooperative cancel token | 3 |
| Bounded concurrency | none | single-threaded walk | 3, 9 |
| Max depth / duration | partial (`max_search_depth`, timeout) | inconsistent across tools | 3 |
| Record permission errors | swallowed | no `scan_errors` table | 1, 3 |
| Full metadata vs selective content vs excluded | exclusions only | no indexing policy tiers | 3 |
| Size/type limits | `read_document` only | no discovery-level limits | 3, 9 |

### 1.3 Full-text retrieval (FTS5)

| Requirement | Current | Gap | P |
|---|---|---|---|
| FTS5 over file content | `search_files` greps live files | no FTS index | 1, 4 |
| Keyword/phrase search | substring/regex only | no ranking, no phrases | 4 |
| Source references | n/a | need `document_chunks` → `entities` FK | 1 |
| Incremental update | none | no triggers/state | 4, 7 |
| Remove stale rows | none | no delete path | 4, 7 |
| Provenance in results | none | no chunk offsets/line numbers | 1, 4 |

Reusable: the **external-content FTS5 + trigger** pattern in
`connectors/store.py:69-98`, and the Rust `replace_source()` pattern in
`tools/storage/sqlite.py:98-119`.

### 1.4 Embeddings and FAISS

| Requirement | Current | Gap | P |
|---|---|---|---|
| Reuse an existing embedder | `Embedder` ABC exists | PC code has its own loader | 4 |
| CPU-efficient model / ONNX if compatible | `all-MiniLM-L6-v2` via ST | ST **broken**; no ONNX path | 4 |
| Lazy load | yes (module global) | global never released | 4 |
| Batch embedding | one `encode(chunks)` call | ignores `embedding_batch_size` | 4, 9 |
| Incremental embedding | hash check per file | no chunk-level diff | 7 |
| Store model name/version with index | **no** | cannot detect model change | 1, 4 |
| Never embed binary/secrets | no policy | `.env` is a supported extension | 4, 6 |
| FAISS stable IDs | assumes `faiss_row == chunks.id-1` | **broken on update/delete** | 1, 4 |
| SQLite as source of truth | partially | FAISS is authoritative in practice | 4 |
| Rebuild vector index from SQLite | `rebuild_index` deletes everything | no rebuild-from-DB | 4 |
| Handle deleted/changed docs | `remove_document` leaves vectors | stale results | 4 |
| Avoid multiple index copies | one module global | no multi-process guard | 9 |

### 1.5 Hybrid and graph-aware retrieval

| Requirement | Current | Gap | P |
|---|---|---|---|
| Combine keyword + semantic + graph + freshness + confidence | none | no fusion pipeline | 5 |
| Configurable ranking weights | none | no config | 5 |
| Evaluate weights on a dataset | none | no dataset | 5, 10 |
| Return path, excerpt, entity id, score, method, relationships | partial (path/excerpt/score) | no entity id, no method, no graph evidence | 5 |
| Query understanding (project/concept detection) | model-driven tool choice | no deterministic resolver | 5 |
| Bounded live checks | none | index-first not implemented | 5, 8 |
| Do not scan drive per query | violated | every query walks | 5, 8 |

Reusable: `tools/storage/hybrid.py::reciprocal_rank_fusion` and
`connectors/hybrid_search.py` (BM25 + dense RRF, per-source filters).

### 1.6 Security guardrails

| Requirement | Current | Gap | P |
|---|---|---|---|
| Central policy used by every PC tool | none | 32 tools each do ad-hoc `resolve()` | 6 |
| Canonicalize + validate paths | `.resolve()` only | no containment | 6 |
| Enforce allowed roots | `allowed_search_roots` unused when `root` passed | bypass | 6 |
| Deny outside roots | no | bypass | 6 |
| Path traversal detection | no | `..` resolved silently | 6 |
| Symlink/junction escape | no | escape possible | 6 |
| Windows ACL | relies on OS errors | not classified | 6 |
| File-size limits | `read_document` only | other readers unbounded | 6, 9 |
| Operation timeouts | per-tool spec | no global budget | 6, 9 |
| Concurrency/memory limits | none | none | 6, 9 |
| Secret detection/redaction | `is_sensitive_file`, `SecretScanner` exist | **unused by PC** | 6 |
| Treat file content as untrusted | no | direct prompt injection | 6 |
| Prompt-injection prevention | `InjectionScanner` exists | **unused by PC** | 6 |
| Approval for destructive ops | `requires_confirmation` gate exists | CLI auto-approves | 6 |
| Approval for discovered scripts | no | `shell_exec` enabled | 6 |
| Audit logs | `AuditLogger` exists | **unused by PC** | 6 |
| Fail-closed | no | errors fall back to `Path.home()` | 6 |

### 1.7 Incremental indexing

| Requirement | Current | Gap | P |
|---|---|---|---|
| Initial discovery | ad-hoc | no persistent state | 3 |
| Metadata/hash comparison | per-file hash in semantic only | no global hash table | 7 |
| Incremental update | semantic only, buggy | no chunk diff | 7 |
| Rename/move | none | no inode/file-id strategy | 7 |
| Deletion detection | none | no reconciliation | 7 |
| Change notifications | none | optional | 7 |
| Periodic reconciliation | none | needed | 7 |
| Checkpoints / restart recovery | none | no `index_state` | 7 |
| No re-embed unchanged | per-file hash only | no chunk-level | 7 |

### 1.8 Integration with existing tools

| Requirement | Current | Gap | P |
|---|---|---|---|
| Filesystem tools query index first | no | live walk | 8 |
| Project tools reuse index | no | re-read files | 8 |
| Document tools reuse parsed cache | no | re-parse | 8 |
| Monitoring tools stay as-is | yes | — | — |
| Avoid duplicate public tools | 32 already; semantic duplicates storage | consolidate | 8 |

### 1.9 Performance / resources

| Requirement | Current | Gap | P |
|---|---|---|---|
| Configurable limits | partial | no unified `[limits]` section | 9 |
| No unbounded scans | violated (`Path.home()`) | default root is the whole home dir | 9 |
| No model load for metadata queries | monitoring doesn't; semantic always embeds | need split | 9 |
| Graceful partial results with warning | timeouts return nothing | no partial/`truncated` flag | 9 |
| Memory bounds | none | FAISS + torch can spike | 9 |
| No duplicate indexing | three stacks | consolidate | 8, 9 |

### 1.10 Testing / docs

| Requirement | Current | Gap | P |
|---|---|---|---|
| Automated tests | **none** for PC | create `tests/pc_intelligence/` | 10 |
| Graph tests | none | — | 10 |
| Search tests | none | — | 10 |
| Security tests | none for PC | — | 10 |
| Reliability tests | none | — | 10 |
| Performance benchmarks | none | measure on this laptop | 10 |
| Architecture docs | `IMPLEMENTATION_PLAN.md` (plan only) | write 7 docs | 11 |

---

## 2. Defect register (code-level, reproducible)

Severity: **C**ritical / **H**igh / **M**edium / **L**ow.

| ID | Sev | Defect | Evidence | Impact |
|---|---|---|---|---|
| `D-01` | C | Explicit `root` bypasses the allowlist entirely. | `filesystem.py:296, 574, 1002, 1107, 1205` (`[_resolve_path(root_str)] if root_str else ...`) | Any path on disk can be read. |
| `D-02` | C | FAISS row index assumed to equal `chunks.id - 1`. | `semantic.py:238` (`(int(idx) + 1,)`) | Wrong excerpts after any re-index; stale results after delete. |
| `D-03` | H | Default search root is `Path.home()`. | `filesystem.py:92-94` | Whole-profile scans; 30 s timeouts; AppData traversal. |
| `D-04` | H | `.env` / `.env.example` are supported document extensions. | `config.py:82`; `document.py` parser dispatch | Secrets parsed, summarized, embedded, sent to the model. |
| `D-05` | H | No `is_sensitive_file` check in any PC tool. | `rg is_sensitive_file src/openjarvis/pc_intelligence` → 0 hits | Credential files readable. |
| `D-06` | H | No symlink/junction containment. | `_resolve_path` only (`filesystem.py:48-50`, `document.py:36`) | Escape from approved root. |
| `D-07` | H | CLI auto-approves confirmations. | `ask.py:492, 530` (`lambda prompt: True`) | `shell_exec` (destructive) runs without consent. |
| `D-08` | H | Document content is fed to the model with no injection scan. | `document.py:766-783`; `InjectionScanner` unused | Prompt injection from files. |
| `D-09` | H | Embedder cannot load. | `sentence_transformers` ImportError (huggingface-hub) | Semantic search is dead. |
| `D-10` | M | `remove_document` deletes DB rows but not vectors. | `semantic.py:258-270` | Deleted files still returned. |
| `D-11` | M | `rebuild_index` deletes index + metadata, not incremental. | `semantic.py:649-687` | Full re-embed cost. |
| `D-12` | M | `embedding_batch_size` ignored. | `semantic.py:181` | Memory spike on large files. |
| `D-13` | M | `embedding_model` config ignored; hardcoded default. | `semantic.py:43-49, 175` | Config lies. |
| `D-14` | M | No model/version/dimension metadata. | `semantic.py:60-112` | Silent corruption if model changes. |
| `D-15` | M | `search_documents`/`summarize_document` have no size cap. | `document.py:592-651`, `737-768` | Large-file DoS. |
| `D-16` | M | `_get_semantic_config()` returns the wrong object type on error. | `semantic.py:31` | Attribute errors. |
| `D-17` | M | `_build_tools` swallows config errors → `_config=None`. | `ask.py:409-410` | Tool crashes on first access. |
| `D-18` | M | Exclusions are over-broad and inconsistent. | `filesystem.py:53-80`; `config.toml:100-119` | `*.log` excluded although `analyze_log_file` exists; `env` matches any component named `env`. |
| `D-19` | M | No partial-result contract. | timeout paths return empty | Model says "not found" when scan was truncated. |
| `D-20` | L | `find_duplicate_files` hashes unbounded files. | `filesystem.py:1196+` | CPU/IO spike. |
| `D-21` | L | `get_file_metadata` optional SHA256 of huge files. | `filesystem.py:871+` | Latency. |
| `D-22` | L | Monitoring cache config unused. | `config.py:130` | Repeated `psutil` calls. |
| `D-23` | L | Scratch/debug files in repo root. | `check_trace*.py`, `fix_*.py` | Noise. |
| `D-24` | L | `pdfplumber` missing; connectors PDF ingest broken. | `tools/storage/ingest.py:205` | Connector-only. |
| `D-25` | L | BM25 Rust backend missing `delete`/`clear`; tests fail. | `tests/memory/test_bm25.py` | Pre-existing. |

---

## 3. Schema comparison: proposed vs existing

The target architecture asks for: `entities`, `relationships`, `file_metadata`,
`code_symbols`, `content_fts`, `index_state`, `file_hashes`,
`entity_embeddings`, `scan_errors`.

| Proposed | Nearest existing | Decision |
|---|---|---|
| `entities` | `knowledge_graph.entities` | **Reuse + migrate** (add columns) |
| `relationships` | `knowledge_graph.relations` | **Reuse + migrate** (provenance, unique key) |
| `file_metadata` | none (only `semantic_metadata.documents`) | **New** |
| `code_symbols` | none | **New** |
| `content_fts` | `documents_fts`, `knowledge_fts` | **New** (pattern reuse) |
| `index_state` | none | **New** |
| `file_hashes` | `semantic_metadata.documents.file_hash` | **New** (move out of doc table) |
| `entity_embeddings` | none (`chunks` has no vector id) | **New** |
| `scan_errors` | none | **New** |
| — | `semantic_metadata.documents/chunks` | **Migrate then retire** |
| — | `knowledge_chunks` | **Leave** (connectors domain) |
| — | `documents` (memory.db) | **Leave** (agent memory) |

Additional table required by the design (justified, not in the original list):

- `document_chunks` — the single source of chunk text, offsets, and line ranges.
  `content_fts` is an external-content index over it; `entity_embeddings` points
  at its rows. Without it, FTS and FAISS would each duplicate text.
- `schema_migrations` — versioned, reversible migrations.

### 3.1 Where the graph lives

**Decision: one graph database, `~/.openjarvis/knowledge_graph.db`**, owned by an
extended `KnowledgeGraphMemory` + a new `pc_intelligence/graph/` service.

Rationale:

- `knowledge_graph.db` **does not exist yet** in this installation, so there is
  no data to preserve and no compatibility burden.
- Creating a second graph DB would duplicate the `entities`/`relations` tables —
  explicitly forbidden.
- The existing `kg_*` tools keep working because the base columns are unchanged;
  new columns are nullable/additive.

Risk: filesystem-scale row counts (hundreds of thousands) in the same DB as
agent memory. Mitigation: WAL mode, separate connection per process, indexes on
`parent_id`/`path`, and a `namespace` column (`pc` vs `agent`) so queries never
mix domains.

### 3.2 Migration and rollback

| Step | Action | Rollback |
|---|---|---|
| M1 | `PRAGMA user_version` check; create `schema_migrations` | drop new tables |
| M2 | Add nullable columns to `entities` / `relations` | `ALTER TABLE ... DROP COLUMN` (SQLite ≥ 3.35; 3.53 OK) |
| M3 | Create new tables + indexes in one transaction | drop in reverse order |
| M4 | Backfill `entities` from `semantic_metadata.documents` (paths only, no re-embed) | delete `namespace='pc'` rows |
| M5 | Build `content_fts` from `document_chunks` | drop FTS + triggers |
| M6 | Verify `PRAGMA integrity_check`, `foreign_key_check` | restore DB from pre-migration copy |
| M7 | Keep `semantic_metadata.db` read-only until Phase 4 verification passes | re-point config |

Every migration writes a timestamped copy of the DB to
`~/.openjarvis/backups/` before applying. Migrations are idempotent and run
inside `BEGIN IMMEDIATE`.

---

## 4. Reuse map (do not rebuild)

| Need | Reuse | File |
|---|---|---|
| Path sensitivity | `is_sensitive_file()` | `security/file_policy.py:44` |
| Secret/PII redaction | `SecretScanner`, `PIIScanner`, `BoundaryGuard` | `security/scanner.py`, `security/boundary.py:27` |
| Prompt-injection scan | `InjectionScanner.scan()` | `security/injection_scanner.py` |
| Capability grants | `CapabilityPolicy`, `Capability` enum | `security/capabilities.py` |
| Audit trail | `AuditLogger` (hash chain) | `security/audit.py` |
| Confirmation gate | `ToolSpec.requires_confirmation` + executor | `tools/_stubs.py:129, 400-413` |
| RRF fusion | `reciprocal_rank_fusion()` | `tools/storage/hybrid.py:12` |
| Embedder abstraction | `Embedder`, `OllamaEmbedder` | `tools/storage/embeddings.py:10,59` |
| FTS5 + triggers | `knowledge_chunks` / `knowledge_fts` DDL | `connectors/store.py:29-112` |
| Atomic source replace | `SQLiteMemory.replace_source()` | `tools/storage/sqlite.py:98` |
| Document parsing | `_parse_document`, `_detect_language` | `pc_intelligence/tools/document.py:349` |
| Chunking | `_chunk_text()` (or `tools/storage/chunking.py`) | `pc_intelligence/tools/semantic.py:313` |
| Graph nodes/edges | `Entity`, `Relation`, `KnowledgeGraphMemory` | `tools/storage/knowledge_graph.py` |
| Monitoring | 8 `psutil` tools | `pc_intelligence/tools/monitoring.py` |
| Tool registration | `@ToolRegistry.register` + import list | `tools/__init__.py:53` |

---

## 5. Decisions that need approval before Phase 1

1. **Graph DB location.** Reuse `knowledge_graph.db` (recommended) vs a new
   `pc_graph.db`. This document recommends reuse to avoid duplicate tables.
2. **Embedding backend.** Fix `huggingface-hub` and use MiniLM (384-d, ONNX if
   available) vs use Ollama `nomic-embed-text` (768-d, no torch). Recommend
   benchmarking both in Phase 4 and choosing on measured latency/RAM.
3. **Default search roots.** Replace `Path.home()` with `project_scan_dirs` +
   explicit approved roots. This will make "find my file" fail for files outside
   those roots unless the user approves a root; that is the intended fail-closed
   behaviour.
4. **`.env` handling.** Remove `.env*` from `supported_extensions` and always
   deny via `is_sensitive_file`, even if the user asks. Recommend hard deny.
5. **CLI approval.** Replace `lambda prompt: True` with an interactive prompt or
   a `--yes` flag; default to deny in non-interactive mode. This changes UX for
   `shell_exec`.
6. **Baseline commit.** Commit the current working tree (after deleting scratch
   files) as the Phase 0 checkpoint, or create a branch `pc-intelligence-v2`.

---

## 6. Scope boundaries

In scope for the next phases:

- One graph DB, one FTS index, one vector index, one hybrid retriever.
- Extending existing PC tools to use them.
- Policy layer and tests.

Explicitly out of scope:

- Neo4j / Elasticsearch / Redis / any server.
- Re-indexing every file's content (metadata-first, selective content).
- A separate chatbot UI or a second agent.
- Rewriting `tools/storage` or `connectors` internals.
- Fixing unrelated pre-existing failures (BM25 Rust API, connectors PDF) except
  where they block a phase.

---

## 7. Acceptance traceability

| # | Acceptance criterion | Closed by |
|---|---|---|
| 1 | Metadata entity per accessible file/folder | P2, P3 |
| 2 | Selective content indexing | P3, P4 |
| 3 | Keyword + semantic + graph retrieval | P4, P5 |
| 4 | Incremental updates | P7 |
| 5 | No unnecessary re-embedding | P7 |
| 6 | Bounded traversal | P2, P9 |
| 7 | Existing PC tools functional | P8, P10 |
| 8 | Unauthorized access denied | P6 |
| 9 | Destructive actions require approval | P6 |
| 10 | Resource limits enforced | P9 |
| 11 | Automated tests pass | P10 |
| 12 | Real benchmarks documented | P10, P11 |
