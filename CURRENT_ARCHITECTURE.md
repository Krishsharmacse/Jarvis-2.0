# CURRENT_ARCHITECTURE.md

> Phase 0 deliverable — repository audit of OpenJarvis PC Intelligence.
> This document describes **what exists today**, derived from source and runtime
> introspection. It does not propose the future design; that is in
> `PHASED_IMPLEMENTATION_PLAN.md`.

## 0. Audit basis

| Item | Value |
|---|---|
| Repository | `C:\Users\godof\AppData\Local\OpenJarvis\src` |
| Git | yes; baseline commit `6656b7fed28e2ff1efa4e77987cf351f2d71eec0` |
| Working tree | dirty: 3 modified files, 1 untracked package, 5 untracked scratch files (see §9) |
| Python | 3.11.15 (`.venv`), invoked with `uv run` |
| SQLite | 3.53.1, FTS5 compiled in |
| Rust bridge | present (`openjarvis_rust`) |
| Config | `C:\Users\godof\.openjarvis\config.toml` |
| Runtime tool registry | **88 tools total**, **32 PC Intelligence tools** |

Evidence sources: source files under `src/openjarvis/`, `ToolRegistry.keys()`
at runtime, live SQLite schemas in `~/.openjarvis`, and the existing test suite.

---

## 1. System context

OpenJarvis is a local-first agent runtime. `jarvis ask` runs a single agent turn
against a local engine (Ollama here) with a set of tools resolved from a global
registry. PC Intelligence is a **tool package** bolted onto that runtime; it is
not a separate service.

```
┌──────────────────────────────────────────────────────────────────────────┐
│ CLI: jarvis ask "<query>"                                                │
│  src/openjarvis/cli/ask.py                                               │
│    ├─ load_config() ──────────────► ~/.openjarvis/config.toml            │
│    ├─ resolve engine/model ───────► Ollama (qwen3.5:4b)                  │
│    ├─ _build_tools(tool_names) ───► ToolRegistry (88 tools)              │
│    │     └─ inject per-domain config into PC tools (`tool._config`)      │
│    └─ AgentRegistry["orchestrator"].run()                                │
│           └─ ToolExecutor.execute()                                      │
│                 ├─ timeout guard (spec.timeout_seconds)                  │
│                 ├─ capability policy (optional)                          │
│                 ├─ confirmation gate (requires_confirmation)             │
│                 └─ tool.execute(**args)                                  │
└──────────────────────────────────────────────────────────────────────────┘
```

### 1.1 Tool registration

`src/openjarvis/tools/__init__.py` imports every built-in tool module so that
`@ToolRegistry.register(...)` decorators run. PC Intelligence modules are
imported by **absolute** path (lines 53–58):

```python
"openjarvis.pc_intelligence.tools.filesystem",
"openjarvis.pc_intelligence.tools.project",
"openjarvis.pc_intelligence.tools.document",
"openjarvis.pc_intelligence.tools.semantic",
"openjarvis.pc_intelligence.tools.monitoring",
```

Each module registers its classes on import. A relative import would resolve to
`openjarvis.tools.openjarvis...` and silently fail, so the absolute branch is
load-bearing.

### 1.2 Tool instantiation and config injection

`cli/ask.py:331-413` (`_build_tools`) maps tool name → domain config:

| Domain | Config object injected | Tools |
|---|---|---|
| filesystem | `pc_config.filesystem` | 9 |
| project | `pc_config.project` | 7 |
| document | `pc_config.document` | 4 |
| semantic | `pc_config.semantic` | 4 |
| monitoring | `pc_config.monitoring` | 8 |

Injection is `tool = tool_cls(); tool._config = <sub-config>`. On any exception
it falls back to `tool_cls()` with `_config = None`. Several tools also contain
module-level `_get_*_config()` helpers that re-read global config, so there are
**two config resolution paths** that can disagree (see gap `G-CONFIG-1`).

### 1.3 Execution gate

`src/openjarvis/tools/_stubs.py`:

- `ToolSpec.requires_confirmation: bool = False` (line 129)
- `ToolExecutor.execute()` enforces `spec.timeout_seconds`, optional capability
  policy, optional rate limiter, and the confirmation gate (lines 400–413).

`cli/ask.py:492` and `:530` pass `confirm_callback=lambda prompt: True`, i.e.
**the CLI auto-approves every tool that requests confirmation**. This matters
because `shell_exec` sets `requires_confirmation=True`
(`tools/shell_exec.py:95`).

---

## 2. PC Intelligence package

Location: `src/openjarvis/pc_intelligence/`

```
pc_intelligence/
├── __init__.py            (re-exports config + tools)
├── config.py              (6 dataclass sub-configs, 136 LOC)
└── tools/
    ├── __init__.py        (imports 32 classes)
    ├── filesystem.py      (9 tools, 1,244 LOC)
    ├── project.py         (7 tools, 1,248 LOC)
    ├── document.py        (4 tools,   842 LOC)
    ├── semantic.py        (4 tools,   625 LOC)
    └── monitoring.py      (8 tools,   737 LOC)
```

### 2.1 Actual tool inventory (source-derived)

The previously circulated "27 tools" figure is **wrong**. Runtime introspection
of `ToolRegistry.keys()` returns **32** PC tools:

| # | Tool | Module | Spec timeout | Default root / scope |
|---|---|---|---|---|
| 1 | `find_file` | filesystem | 30 s | `Path.home()` via `_get_allowed_roots` |
| 2 | `find_folder` | filesystem | 30 s | `_get_project_roots()` (project config) |
| 3 | `search_files` | filesystem | 60 s | `Path.home()` |
| 4 | `list_directory` | filesystem | 30 s | caller-supplied path |
| 5 | `get_file_metadata` | filesystem | 30 s | caller-supplied path |
| 6 | `get_recent_files` | filesystem | 30 s | `Path.home()` |
| 7 | `find_large_files` | filesystem | 60 s | `Path.home()` |
| 8 | `find_duplicate_files` | filesystem | 120 s | `Path.home()` |
| 9 | `get_directory_tree` | filesystem | 30 s | caller-supplied path |
| 10 | `detect_projects` | project | 60 s | `project_scan_dirs` |
| 11 | `inspect_project` | project | 30 s | caller-supplied path |
| 12 | `analyze_dependencies` | project | 30 s | caller-supplied path |
| 13 | `identify_entry_points` | project | 15 s | caller-supplied path |
| 14 | `inspect_git_repository` | project | 15 s | caller-supplied path |
| 15 | `generate_project_summary` | project | 30 s | caller-supplied path |
| 16 | `explain_project_architecture` | project | 30 s | caller-supplied path |
| 17 | `read_document` | document | 60 s | caller-supplied path |
| 18 | `search_documents` | document | 120 s | caller-supplied path |
| 19 | `summarize_document` | document | 60 s | caller-supplied path |
| 20 | `analyze_log_file` | document | 30 s | caller-supplied path |
| 21 | `semantic_search` | semantic | 30 s | global FAISS index |
| 22 | `index_directory` | semantic | 300 s | caller-supplied path |
| 23 | `get_index_stats` | semantic | 10 s | global FAISS index |
| 24 | `rebuild_index` | semantic | 10 s | global FAISS index |
| 25 | `get_system_info` | monitoring | 10 s | host |
| 26 | `get_cpu_usage` | monitoring | 5 s | host |
| 27 | `get_memory_usage` | monitoring | 5 s | host |
| 28 | `get_disk_usage` | monitoring | 5 s | host / path |
| 29 | `get_running_processes` | monitoring | 10 s | host |
| 30 | `get_network_status` | monitoring | 5 s | host |
| 31 | `get_battery_status` | monitoring | 5 s | host |
| 32 | `get_system_health` | monitoring | 10 s | host |

Only the monitoring tools are genuinely bounded and fast. Everything filesystem
or document related is a **live walk per query** with no persistent metadata
index.

### 2.2 What each domain actually does

**Filesystem (9).** All built on `_walk_filtered()` (a recursive `iterdir`
generator) or ad-hoc recursive closures. They respect a name/path exclusion
list, a max depth, and (sometimes) a timeout. They return formatted strings plus
`ToolResult.metadata`. There is no index, no cache, no incremental state.

**Project (7).** Heuristic detection over indicator files (`package.json`,
`pyproject.toml`, `Cargo.toml`, `go.mod`, `pom.xml`, …), dependency parsing,
entry-point detection, git subprocess calls, and architecture heuristics. These
are read-only and reasonably scoped, but they re-read files on every call.

**Document (4).** Extension-dispatch parsers: `pypdf` (PDF), `python-docx`,
`pandas`/`openpyxl` (CSV/XLSX), `yaml`, `json`, `xml.etree`, `ast` (Python),
regex (JS/TS). `read_document` enforces `max_document_size_mb`; the other three
do not. Text is truncated for the model, not for the parser.

**Semantic (4).** A bespoke FAISS + SQLite index (`SemanticIndex`) with its own
schema, its own embedder loader, and its own chunker. It is **not** wired to the
existing `tools/storage` memory backends or to `connectors/store.py`.

**Monitoring (8).** Direct `psutil` calls with formatted output. No caching
despite `SystemMonitoringConfig.cache_ttl_seconds` existing.

---

## 3. Configuration model

### 3.1 File → objects

```
~/.openjarvis/config.toml
   └─ core/config.py::JarvisConfig
        ├─ engine / intelligence / agent / tools / system_prompt
        ├─ security: SecurityConfig
        └─ pc_intelligence: PCIntelligenceConfig   (core/config.py:1813)
             ├─ filesystem: FilesystemSearchConfig
             ├─ project:    ProjectDetectionConfig
             ├─ document:   DocumentParsingConfig
             ├─ semantic:   SemanticSearchConfig
             ├─ monitoring: SystemMonitoringConfig
             └─ indexing:   IndexingServiceConfig
```

`PCIntelligenceConfig` is imported at module top in `core/config.py:45` (not
under `TYPE_CHECKING`) and added to `top_sections` at `:2143` so TOML
sub-tables deserialize. `load_pc_intelligence_config()` accepts either a dict,
an existing `PCIntelligenceConfig`, or `None`.

### 3.2 Live configuration

`config.toml` enables 37 tools (the 32 PC tools + `shell_exec`, `file_read`,
`file_write`, `think`, `calculator`) and contains `[pc_intelligence.*]`
sub-tables. Notable values:

- `search_exclusions`: 48 entries, including `AppData`, `OneDrive`, `ProgramData`,
  `Windows`, `dist`, `build`, `node_modules`, `.git`, `.venv`.
- `max_search_depth = 10`, `max_search_results = 100`, `search_timeout_seconds = 30`.
- `project_scan_dirs = [~/Desktop, ~/Documents, ~/Downloads, ~/Projects, ~/dev, ~/code]`.
- `semantic.embedding_model = "all-MiniLM-L6-v2"`, FAISS at
  `~/.openjarvis/semantic_index.faiss`, metadata at `~/.openjarvis/semantic_metadata.db`.
- No `[security]` section → `SecurityConfig` defaults apply (`enabled=True`,
  `enforce_tool_confirmation=True`, `allowed_dirs=[]` = unrestricted).

### 3.3 Config defects observed

| ID | Defect | Evidence |
|---|---|---|
| `G-CONFIG-1` | Two resolution paths: injected `tool._config` vs module `_get_*_config()`. `_build_tools` swallows exceptions and falls back to `tool_cls()` with `_config=None`, which makes tools crash on first attribute access. | `cli/ask.py:389-410`; `filesystem.py:36-45` |
| `G-CONFIG-2` | `semantic._get_semantic_config()` returns `_DEFAULT_CONFIG` (a whole `PCIntelligenceConfig`) instead of `.semantic` on failure. | `semantic.py:20-31` |
| `G-CONFIG-3` | `find_folder` uses the **filesystem** config but the **project** roots. | `filesystem.py:412-414` |
| `G-CONFIG-4` | `monitoring.cache_ttl_seconds` is defined but never used. | `config.py:130` |
| `G-CONFIG-5` | `indexing` config exists but no service consumes it. | `config.py:133-153` |

---

## 4. Persistence layer (what actually exists on disk)

Five SQLite databases in `~/.openjarvis`:

| DB | Size | Owner | Tables |
|---|---:|---|---|
| `memory.db` | 32 KB | `tools/storage/sqlite.py` + Rust | `documents`, `documents_fts` (FTS5, porter unicode61) |
| `semantic_metadata.db` | 32 KB | `pc_intelligence/tools/semantic.py` | `documents`, `chunks`, 3 indexes |
| `traces.db` | 328 KB | `traces/store.py` | `traces`, `trace_steps`, `traces_fts` + triggers |
| `audit.db` | 32 KB | `security/audit.py` | `security_events` |
| `telemetry.db` | 36 KB | `telemetry/store.py` | telemetry tables |

Not present: `knowledge_graph.db`, `knowledge.db` (connectors store),
`semantic_index.faiss` (no vector index has been built yet).

### 4.1 `semantic_metadata.db` schema (the PC index)

```sql
documents(
  id INTEGER PK AUTOINCREMENT,
  file_path TEXT UNIQUE NOT NULL,
  file_hash TEXT NOT NULL,
  file_size INTEGER,
  modified_time REAL,
  indexed_time REAL,
  chunk_count INTEGER DEFAULT 0,
  language TEXT,
  extension TEXT
)
chunks(
  id INTEGER PK AUTOINCREMENT,
  doc_id INTEGER NOT NULL REFERENCES documents(id),
  chunk_index INTEGER NOT NULL,
  text TEXT NOT NULL,
  start_char INTEGER,
  end_char INTEGER
)
```

No FTS table. No graph. No per-file ACL/access status. No model/version/dimension
recorded. No `deleted_at`; rows are hard-deleted while FAISS vectors are not.

### 4.2 Existing graph store (agent memory, unused)

`tools/storage/knowledge_graph.py::KnowledgeGraphMemory`:

```sql
entities(entity_id TEXT PK, entity_type TEXT, name TEXT, properties JSON, created_at REAL)
relations(id INTEGER PK, source_id TEXT, target_id TEXT, relation_type TEXT,
          weight REAL, properties JSON, created_at REAL)
-- indexes on relations(source_id|target_id|relation_type), entities(entity_type)
```

Properties:

- `add_entity` uses `INSERT OR REPLACE` → silently resets `created_at`.
- `add_relation` is a plain `INSERT` with **no uniqueness constraint** → duplicate
  edges accumulate.
- `neighbors()` is one hop; there is **no recursive CTE / multi-hop traversal**.
- No provenance columns (source file, line, method, confidence, extracted_at).
- No file metadata, hashes, index state, scan errors, chunks, FTS, or embeddings.
- No transaction wrapper; each write commits immediately.
- `knowledge_graph.db` does not exist, so the component has never been used in
  this installation.

### 4.3 Existing FTS5 stores

Two production patterns exist and can be copied:

1. `tools/storage/sqlite.py` — Rust-backed `documents` + standalone
   `documents_fts(content, source)`; `replace_source()` atomically replaces all
   chunks for a source. Requires the Rust extension (`MemoryBackendUnavailable`
   if missing).
2. `connectors/store.py::KnowledgeStore` — the most complete store:
   `knowledge_chunks` with `content_hash`, `embedding BLOB`,
   `embedding_model_version`, `deleted_at`, `last_synced`, plus an **external-content**
   FTS5 table (`content='knowledge_chunks'`, `content_rowid='rowid'`) maintained
   by INSERT/DELETE/UPDATE triggers, plus a unique natural key
   `(source, source_id, chunk_index)`.

---

## 5. Retrieval stacks (duplication map)

There are **three** independent retrieval implementations plus the trace FTS:

| Stack | Location | Sparse | Dense | Persistence | Entity IDs | Used by |
|---|---|---|---|---|---|---|
| A. PC semantic | `pc_intelligence/tools/semantic.py` | — | FAISS `IndexFlatIP` | FAISS file + `semantic_metadata.db` | implicit (`chunks.id+1`) | `semantic_search` |
| B. Memory backends | `tools/storage/*` | SQLite FTS5 (Rust), BM25 (Rust) | `FAISSMemory` (in-memory) | `memory.db`; FAISS **not** persisted | doc UUID | `memory_*`, `retrieval` |
| C. Connectors | `connectors/store.py`, `hybrid_search.py`, `embedding_store.py` | FTS5 | embeddings BLOB + cosine | `knowledge.db` | `knowledge_chunks.id` | `knowledge_search`, `knowledge_sql` |
| D. Traces | `traces/store.py` | FTS5 | — | `traces.db` | `trace_id` | trace search |

`tools/storage/hybrid.py::reciprocal_rank_fusion()` already implements weighted
RRF over `RetrievalResult` lists. `connectors/hybrid_search.py::HybridSearch`
implements BM25 + dense RRF with per-source filtering. Neither is used by PC
Intelligence.

### 5.1 Component reuse assessment

| Component | Reusable? | Notes |
|---|---|---|
| `reciprocal_rank_fusion` | **Yes** | Pure function, tested. |
| `Embedder` ABC / `SentenceTransformerEmbedder` / `OllamaEmbedder` | **Yes** | Lazy import; Ollama path needs no torch. ST path currently broken (see §7). |
| `KnowledgeStore` schema/trigger pattern | **Yes, pattern** | Copy the external-content FTS5 + trigger design; do not reuse the table (different domain). |
| `KnowledgeGraphMemory` | **Extend** | Keep as the single graph DB; add columns/tables. Do not create a second graph. |
| `FAISSMemory` | **No, fix** | In-memory only, soft delete, no id map persistence. Not suitable as-is. |
| `pc SemanticIndex` | **No, replace** | Broken id mapping, no model metadata, no FTS. Migrate its data. |
| `tools/storage/ingest.py` | Partial | Uses `pdfplumber`, which is **not installed**. `pc document.py` uses `pypdf` and works. |
| `security/*` | **Yes** | `is_sensitive_file`, `BoundaryGuard`, `InjectionScanner`, `CapabilityPolicy`, `AuditLogger` all exist and are tested. |
| `psutil` monitoring | **Yes** | Keep as-is; add caching later. |

---

## 6. Data flow for a typical question

```
"Find my Web3Task folder"
  → orchestrator picks find_folder(pattern="web3task")
  → FindFolderTool.execute()
      roots = _get_project_roots()            # Desktop, Documents, Downloads, ...
      for root: recursive iterdir() with:
          _is_excluded(entry, exclusions)
          _matches_pattern(entry.name, pattern)
          timeout (default 10 s, hard-capped)  # currently 30 s after fix
      return formatted string + metadata
  → model composes answer
```

No index is consulted. The walk cost is proportional to the number of
directories under every project root, on every question.

### 6.1 Measured behaviour during this audit

These are real observations, not estimates:

| Observation | Result |
|---|---|
| Directories under `C:\Users\godof\Desktop` | 641 |
| Full recursive walk of Desktop, no timeout | **28.67 s** |
| `find_file("*.ts", root="C:\Users\godof")` | **timed out at 30 s** (trace `778d11105b3a4f07`) |
| `search_files("\\.ts$")` with no root | **timed out at 60 s** (same trace) |
| `find_folder("web3task", timeout=30, max_dirs=10000)` | succeeded (1 result) |
| End-to-end `jarvis ask "Find my Web3Task folder"` | 247 s wall clock (model-dominated) |
| End-to-end `jarvis ask "Explain my Web3Task project"` | 758 s wall clock |
| `jarvis ask "Find TypeScript files in my Web3Task project"` | hit `max_turns` after 367 s |

The model latency (2–12 min/turn on `qwen3.5:4b`, CPU-only) dominates, but tool
timeouts and repeated full walks multiply the number of turns.

---

## 7. Dependency and runtime health

Installed (verified via `importlib.metadata`):

| Package | Version | State |
|---|---|---|
| `faiss-cpu` | 1.16.1 | OK |
| `numpy` | 2.2.6 | OK |
| `psutil` | 7.2.2 | OK |
| `pypdf` | 7.3.0 | OK |
| `python-docx` | 1.2.0 | OK |
| `pandas` | 3.0.0 | OK |
| `openpyxl` | 3.1.5 | OK |
| `PyYAML` | 6.0.3 | OK |
| `rank-bm25` | 0.2.2 | OK |
| `GitPython` | 3.2.1 | OK |
| `torch` | 2.15.0 | installed |
| `transformers` | 5.26.0 | **broken** |
| `huggingface-hub` | 1.33.0 | **incompatible** (transformers requires `>=2.4,<3`) |
| `sentence-transformers` | 6.3.0 | **unimportable** (cascade from above) |
| `onnxruntime` | 1.23.2 | installed |
| `pdfplumber` | — | **missing** (`connectors/ingest.py:205` fails) |
| `pytest` | — | **not installed** in the project venv |

Consequences:

- `semantic_search` and `index_directory` currently cannot embed anything: the
  first `sentence_transformers` import raises `ImportError`.
- `connectors` PDF ingestion is broken independently of PC Intelligence.
- The repo's test suite cannot run without `uv run --with pytest`.

---

## 8. Test coverage today

- **`tests/pc_intelligence/` does not exist.** Zero automated tests cover the 32
  PC tools, the semantic index, or the config loader.
- The reusable storage layer has tests. Running
  `tests/memory` + `tests/tools/test_knowledge_graph.py`:

```
268 passed, 7 failed, 8 skipped, 1 error in 8.01s
```

Failures (all pre-existing, none introduced by PC Intelligence):

| Test | Failure | Root cause |
|---|---|---|
| `test_bm25.py::test_store_returns_id` | id length 36 ≠ 32 | Rust backend returns UUID with dashes |
| `test_bm25.py::test_delete` | `'builtins.BM25Memory' object has no attribute 'delete'` | Rust BM25 lacks `delete` |
| `test_bm25.py::test_delete_nonexistent` | same | same |
| `test_bm25.py::test_clear` | same class of error | Rust BM25 lacks `clear` |
| `test_storage_suite.py::...[faiss]` ×3 | `FAISSMemory.__init__() got an unexpected keyword argument 'db_path'` | FAISS backend is in-memory only; tests expect persistence |
| `test_embeddings.py` (collection) | `huggingface-hub` version conflict | §7 |

This is the honest baseline. Any Phase 10 claim of "tests pass" must account for
these pre-existing failures or fix them explicitly.

---

## 9. Working-tree state (uncommitted)

```
 M src/openjarvis/cli/ask.py
 M src/openjarvis/core/config.py
 M src/openjarvis/tools/__init__.py
?? IMPLEMENTATION_PLAN.md
?? check_trace.py
?? check_trace2.py
?? fix_filesystem.py
?? fix_other_tools.py
?? src/openjarvis/pc_intelligence/
```

The `check_trace*.py` and `fix_*.py` files are scratch artefacts from the
previous session and should be removed before a baseline commit. No Phase 0
source changes were made.

---

## 10. Architecture summary

**Strengths**

- Clean tool-registry integration; tools are discoverable and individually
  testable.
- Config is fully dataclass-typed and TOML-driven.
- A mature security package already exists (sensitive-file policy, secret/PII
  scanning, injection scanner, capability policy, hash-chained audit log).
- Three working persistence patterns (FTS5, FAISS, RRF) to reuse.
- CPU-only monitoring tools are solid.

**Core weaknesses**

1. **No metadata index.** Every filesystem question is a live walk; cost grows
   with the disk and is paid per query.
2. **No graph.** The only graph store has no provenance, no traversal, and has
   never been instantiated.
3. **No keyword search over file content.** `search_files` greps live trees with
   a 60 s cap.
4. **Semantic index is incorrect under update.** FAISS row `i` is assumed to be
   `chunks.id = i+1`; re-indexing or deleting breaks the mapping, and vectors
   are never removed.
5. **No policy layer in PC tools.** Explicit `root` bypasses the allowlist;
   `.env` is a supported document extension; nothing calls `is_sensitive_file`.
6. **No incremental state.** No hashes, no scan checkpoints, no change detection.
7. **No tests** for the package.
8. **Duplicated retrieval code** across three stacks, none of which is the
   source of truth.
