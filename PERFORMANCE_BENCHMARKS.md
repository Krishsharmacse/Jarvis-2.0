# Performance Benchmarks

> All numbers below are **real measurements** from this machine. Nothing is
> extrapolated. Re-run with:
>
> ```powershell
> $env:OPENJARVIS_RUN_PERF="1"
> uv run --with pytest --with pytest-asyncio python -m pytest `
>   tests/pc_intelligence/test_performance.py -q -s
> ```
>
> The benchmarks are opt-in (`pytest.mark.slow`, skipped unless
> `OPENJARVIS_RUN_PERF=1`). They never run in the default lane.

## Test machine

| Component | Value |
|---|---|
| CPU | Intel Core i5-1135G7 |
| RAM | 20 GB |
| GPU | none used (CPU-only) |
| OS | Windows |
| Python | 3.11.15 |
| SQLite | 3.53.1 (FTS5) |
| FAISS | faiss-cpu 1.16.1 |

## 1. Scan + incremental rescan (2,000 files)

Synthetic tree: 100 directories × 20 Python files. Embedder: **hash**
(dim 64), so embedding cost is not representative of a real model.

| Metric | Cold scan | Warm rescan |
|---|---|---|
| Files | 2,000 | 2,000 |
| Wall time | **111.356 s** | **13.306 s** |
| Throughput | **18.0 files/s** | **150.3 files/s** |
| Unchanged files | — | 2,000 |
| Chunks | 2,000 | 2,000 |
| Embeddings | 2,000 | 2,000 |
| Graph DB size | **3.75 MB** | 3.75 MB |
| FAISS size | **0.488 MB** | 0.488 MB |

**Reading:** the warm rescan is ~8× faster than the cold scan because it reads
no unchanged content and re-embeds nothing. This is the incremental guarantee,
measured.

**Variance:** a previous run of the same benchmark recorded cold
`144.258 s` (13.9 files/s) and warm `14.456 s`. Cold-scan time varies with
filesystem cache and machine load; the warm/cold ratio held at ~8–10×.

## 2. FTS query latency (2,000 chunks)

60 queries over 2,000 chunks, mixed common and rare terms.

| Metric | Value |
|---|---|
| Chunks | 2,000 |
| Queries | 60 |
| Total time | **0.438 s** |
| Mean per query | **7.31 ms** |
| p50 | **8.88 ms** |
| p95 | **13.46 ms** |
| Hits returned | 820 |
| Graph DB size | **0.73 MB** |

p50 is slightly above the mean because a few queries return zero hits and
finish very fast; the distribution is left-skewed, not right-skewed.

## 3. Real repository scan

A read-only scan of this repository's `src/` tree:

| Metric | Value |
|---|---|
| Files | 976 |
| Wall time | **11.7 – 22.5 s** |

The range reflects cold vs. warm filesystem cache and machine load; it is not a
single stable number. Treat it as an order-of-magnitude figure.

## 4. What is *not* benchmarked here

- **Real embedding models.** The benchmarks use the hash embedder. Ollama
  (`nomic-embed-text`) and sentence-transformers are slower; their cost is
  dominated by model inference, not by the graph. Ollama indexing sends each
  configured embedding batch in one request; older servers fall back to the
  single-input endpoint.
- **LLM response latency.** `qwen3.5:4b` on this CPU takes roughly 2–13 minutes
  per response. That is a model/engine property, not an index property.
- **FAISS search at scale.** The index is exact (`IndexFlatIP`); latency grows
  linearly with chunk count. At 2,000 chunks it is negligible; at millions,
  plan for an IVF/HNSW upgrade.

## 5. Resource guardrails

The limits below are enforced by the scanner and retrieval layers (Phase 9).
When a limit is hit, the result is marked `truncated` with a warning instead of
silently returning "not found".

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

Idle FAISS handles are released by `release_idle_indexes()` after 300 s; SQLite
is authoritative and the index reloads lazily on the next search.
