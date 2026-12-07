# Testing Report

> Status: **PC Intelligence lane green.** 214 passed, 2 skipped (opt-in
> performance benchmarks). No test result in this report is invented; every
> number comes from an actual run on this machine.

## 1. How to run

```powershell
cd "$env:LOCALAPPDATA\OpenJarvis\src"
$env:PYTHONPATH="$env:LOCALAPPDATA\OpenJarvis\src\src"

# PC Intelligence lane
uv run --with pytest --with pytest-asyncio python -m pytest `
  tests/pc_intelligence tests/tools/test_knowledge_graph.py -q

# Opt-in performance benchmarks
$env:OPENJARVIS_RUN_PERF="1"
uv run --with pytest --with pytest-asyncio python -m pytest `
  tests/pc_intelligence/test_performance.py -q -s
```

`pytest` is not installed in the project venv; the `uv run --with` form above
is the supported way to run the suite.

## 2. Result

```text
214 passed, 2 skipped
```

Observed wall time for the full lane ranged from **9.57 s to 27.88 s** across
runs on the same machine; the spread is filesystem cache and load, not test
behaviour.

The 2 skipped tests are `test_scan_and_incremental_rescan` and
`test_fts_query_latency`, skipped unless `OPENJARVIS_RUN_PERF=1`.

## 3. Coverage by module

| Tests | Module |
|---:|---|
| 24 | `test_policy.py` — fail-closed authorization, sensitive paths |
| 20 | `test_security_guardrails.py` — central gate, redaction, injection, audit |
| 17 | `test_scanner.py` — bounded walk, budgets, checkpoints, cancellation |
| 14 | `test_query_understanding.py` — path/ext/symbol/project hints |
| 13 | `test_pipeline.py` — seeds, fusion, policy filter, expansion |
| 12 | `test_roots.py` — root precedence, no home fallback |
| 12 | `test_chunking.py` — newline-aware, forward-progress splitting |
| 12 | `test_graph_store.py` — entities, metadata, chunks |
| 12 | `test_knowledge_graph.py` — legacy KG tools |
| 11 | `test_incremental.py` — hashes, chunk reuse, rename, reconcile |
| 11 | `test_tool_integration.py` — graph-backed read tools |
| 10 | `test_graph_traversal.py` — relation traversal |
| 8 | `test_graph_fts.py` — FTS5 search and snippets |
| 7 | `test_hybrid.py` — RRF fusion and boosts |
| 7 | `test_embeddings.py` — backend selection and laziness |
| 7 | `test_vector_index.py` — FAISS mapping, rebuild, stale rows |
| 7 | `test_limits.py` — Phase 9 limits, partial results, idle release |
| 5 | `test_graph_schema.py` — schema and integrity |
| 5 | `test_reliability.py` — reopen, integrity, stale vectors, rebuild |
| 2 | `test_performance.py` — opt-in benchmarks |
| **216** | **total collected** (214 pass, 2 skip) |

## 4. What is explicitly verified

- **Security:** sensitive dirs (`.ssh`, `.aws`, …) are denied and not indexed;
  no home-directory fallback; non-interactive confirmation = denial; `.env*`
  is not in supported extensions.
- **Graph-first reads:** `find_file`, `search_files`, `list_directory`,
  `get_recent_files`, `find_large_files`, `find_duplicate_files`,
  `get_directory_tree`, `search_documents`, `semantic_search`,
  `get_index_stats`, `rebuild_index` answer from the graph and set
  `metadata.source == "graph"`.
- **Duplicate scoping:** `find_duplicate_files` respects the requested `root`
  and `min_size_mb`; graph results are filtered before they are reported.
- **Incremental:** second scan embeds nothing; one-line change re-embeds one
  chunk; rename reuses embeddings; partial scans do not delete unseen files.
- **Recovery:** graph survives close/reopen; integrity check is `ok`; stale
  FAISS rows are skipped; rebuild drops deleted chunks.
- **Limits:** `max_files`, `max_rss_mb` and cancellation return partial results
  with warnings; result caps emit `truncated` + `warnings`.
- **Laziness:** metadata-only tools never construct an embedder.

## 5. Known pre-existing failures (outside this lane)

These are **not** caused by the PC Intelligence work and are not counted above:

- `tests/memory/test_bm25.py` — UUID length assumptions; missing Rust
  `delete`/`clear`.
- `tests/memory/test_storage_suite.py` — FAISS `db_path` kwarg mismatch.
- `tests/memory/test_embeddings.py` — collection error.
- `sentence-transformers` / `transformers` fail to import because of a
  `huggingface-hub` version conflict (`>=2.4.0,<3.0` required, `1.33.0`
  installed). The semantic backend degrades to Ollama or the hash fallback.
- `pdfplumber` is missing, so the legacy connector PDF path is broken.

## 6. Lint

New files pass `ruff check`:

```powershell
uv run --with ruff ruff check `
  src/openjarvis/pc_intelligence/tools/graph_bridge.py `
  src/openjarvis/pc_intelligence/tools/graph_runtime.py `
  tests/pc_intelligence/test_tool_integration.py `
  tests/pc_intelligence/test_limits.py `
  tests/pc_intelligence/test_reliability.py `
  tests/pc_intelligence/test_performance.py
```

Pre-existing lint debt in `tools/semantic.py` and `tools/document.py` is left
untouched to avoid a mass reformat; only new or functional `F`/`E9` errors were
fixed. The unused imports in `tools/filesystem.py` were removed because that
file was edited for Phase 8/9.

## 7. Reproducibility notes

- Every test uses a temporary directory; nothing touches the real
  `~/.openjarvis` database.
- `OPENJARVIS_PC_AUDIT_DB` overrides the audit database for isolation.
- `set_tool_policy` / `reset_tool_policy` isolate the process policy.
- Benchmarks are real but hardware-specific; see `PERFORMANCE_BENCHMARKS.md`.
