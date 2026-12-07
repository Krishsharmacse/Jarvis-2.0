# Indexing and Recovery

> Status: **implemented and tested** (`tests/pc_intelligence/test_incremental.py`,
> `test_scanner.py`, `test_reliability.py`). The indexer never modifies or
> deletes a user file. "Delete" always means "remove from the index".

## 1. One graph, one index

- **Graph database:** `~/.openjarvis/knowledge_graph.db` (SQLite + FTS5).
- **Vector index:** `~/.openjarvis/pc_vectors.faiss` (derived; rebuildable).

SQLite is authoritative. `entity_embeddings.vector_id` is the only link between
a FAISS row and a chunk, so a rebuild can renumber rows safely and stale rows
resolve to `None` and are skipped.

## 2. What a scan does

`graph/scanner.py::Scanner` walks approved roots with `os.scandir`, never
following symlinks/junctions. For each file it records:

1. **metadata** — size, extension, mtime, access status;
2. **content hash** — a quick hash (size + mtime + first/last 64 KiB) before a
   full SHA-256;
3. **chunk diff** — added / updated / removed chunks via `GraphStore.sync_chunks`;
4. **scan state** — `begin_scan`, periodic checkpoints, `finish_scan`.

The scanner **does not** create project entities yet; project detection still
uses the policy-approved roots.

## 3. Incremental behaviour

`indexing/incremental.py::Indexer` adds:

| Change | Behaviour |
|---|---|
| Unchanged file | `unchanged_count++`, no read, no re-embed |
| Touch only (mtime changes, content same) | not re-embedded |
| One line changed | only the changed chunk is re-embedded |
| Rename | embeddings **moved** via `reassign_embedding`, not recomputed |
| Delete | reconciled only after a **complete** scan |
| Partial scan | unseen files are **not** deleted |

Hashes are stored in `file_hashes` and mirrored into
`file_metadata.content_hash`, so duplicate detection and hash lookups do not
need a join.

## 4. Resume and reconciliation

- A **completed** scan clears `scan_cursor`.
- A **partial** scan (`timeout`, `max_files`, `max_rss`, `cancelled`) keeps the
  cursor so the next run resumes; `report.previous_cursor` reports it.
- Deletion reconciliation is deferred until a scan completes. A partial scan
  sets `ReconcileReport.deferred = true` and records the reason.
- Periodic reconciliation is driven by
  `indexing.reconcile_interval_minutes` (default `15`). There is no file-watch
  polling beyond this timer.

## 5. Embeddings

Embedding is optional and lazy:

```text
embedding_backend = "auto" → Ollama → sentence-transformers → hash fallback
```

`indexing.embed_on_scan = true` embeds new/changed chunks after a scan when an
embedder is configured. The hash embedder is a deterministic fallback used when
no real model is importable; it is labelled as such and is not a quality
semantic model.

> **Known environment issue:** if `sentence-transformers` fails to import
> because of a `huggingface-hub` version mismatch, `auto` falls back to Ollama
> or the hash embedder. This is reported, not hidden.

## 6. Recovery

| Failure | Recovery |
|---|---|
| Index file missing/corrupt | `rebuild_index(confirm=True)` rebuilds FAISS from SQLite chunks |
| Embedding model changed | rebuild; dimension mismatch is rejected explicitly |
| Scan interrupted | next scan resumes from cursor |
| Stale FAISS rows | skipped at query time; `rebuild_index` drops them |
| Graph reopen | `test_graph_reopen_preserves_data` proves data survives close/reopen |

`GraphStore.integrity_check()` runs `PRAGMA integrity_check`,
`PRAGMA foreign_key_check`, and an FTS5 `integrity-check`.

### Limitation: duplicate detection covers indexed content only

`find_duplicate_files` groups by `file_metadata.content_hash`. A full SHA-256 is
computed only for files the scanner reads as content; large or unsupported
binaries stay metadata-only and therefore are not reported as duplicates from
the graph. When the graph has no matching groups, the tool falls back to a live
size-then-hash walk (still inside the policy roots). This is a deliberate
I/O/CPU tradeoff, not a silent failure: the live fallback is the safety net.

## 7. Tool surface

- `index_directory(path=..., extensions=[...])` — runs the graph `Indexer`.
- `get_index_stats()` — entities, chunks, symbols, embeddings, pending work.
- `rebuild_index(confirm=True)` — rebuilds derived FAISS from graph chunks.
- `semantic_search(query=..., top_k=...)` — uses `RetrievalPipeline` when the
  graph has chunks.

Metadata-only tools (`find_file`, `list_directory`, `get_index_stats`, …) never
build an embedder.
