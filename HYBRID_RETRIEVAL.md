# Hybrid Retrieval

> Status: **implemented and tested**. 213 tests pass in the PC Intelligence
> lane (`2 skipped` are the opt-in performance benchmarks). This document
> describes what actually runs, not an aspirational design.

## 1. One pipeline, three signals

All retrieval goes through
`pc_intelligence/retrieval/pipeline.py::RetrievalPipeline.search()`. Tools do
not each reinvent search. The pipeline combines three independent signals and
fuses them with Reciprocal Rank Fusion (RRF):

| Signal | Source | Weight (`RetrievalConfig`) |
|---|---|---|
| Lexical | SQLite FTS5 over `document_chunks` | `fts_weight = 1.0` |
| Semantic | FAISS `IndexFlatIP` over chunk embeddings (optional) | `semantic_weight = 1.0` |
| Graph | Entity proximity / dependency expansion | `graph_weight = 0.5` |

Freshness adds a small `freshness_weight = 0.1` boost. RRF uses
`rrf_k = 60`.

The pipeline **never walks the filesystem**. It resolves candidate seeds from
the knowledge graph, then searches only the rows the graph already knows about.
This is what keeps metadata-only questions from touching the disk and keeps
semantic search from re-parsing files.

## 2. Query understanding

`retrieval/query_understanding.py::understand_query()` extracts hints before
any search:

- **path hints** — path-like fragments (`src/foo.py`, `C:\...`),
- **extension hints** — `.py`, `.md`, `*.json`, etc.,
- **symbol hints** — `snake_case`, `CamelCase`, `dotted.name`,
- **project hints** — matched against known project names from the graph.

Hints are used to constrain seeds (`path_prefix`, `entity_type`,
`name_contains`) so a query about one project does not rank the whole machine.

## 3. Evidence, not raw hits

`Evidence` is the unit returned to callers:

```text
entity_id, name, entity_type, path, excerpt, score,
methods=(fts|semantic|graph, ...), relationships=[...], depth
```

- `methods` records which signals contributed, so a caller can explain *why* a
  result ranked where it did.
- `relationships` carries dependency/containment edges (`imports`, `calls`,
  `depends on`, `references`, `contains`, `belongs to`).
- `excerpt` is the FTS snippet or the chunk text, already trimmed to the
  `max_context_chars` budget.

Every result is policy-checked (`Operation.READ`) before it is returned. A hit
that resolves outside an approved root is dropped, not shown.

## 4. Graph expansion

After fusion, the best hits expand over a bounded set of relation types
(`_EXPANSION_TYPES`): `IMPORTS`, `CALLS`, `DEPENDS_ON`, `REFERENCES`,
`CONTAINS`, `BELONGS_TO`. Expansion is depth-limited by
`RetrievalConfig.max_graph_depth` (default `2`) and capped by
`LimitsConfig.max_graph_depth` (default `3`). Expansion is how "what depends on
this module" and "what is in this project" are answered without a filesystem
walk.

## 5. Configuration

```toml
[pc_intelligence.retrieval]
fts_weight = 1.0
semantic_weight = 1.0
graph_weight = 0.5
freshness_weight = 0.1
rrf_k = 60
max_results = 50
max_context_chars = 12000
max_graph_depth = 2
semantic_enabled = true
embedding_backend = "auto"        # auto | ollama | sentence-transformers | hash
embedding_model = "all-MiniLM-L6-v2"
ollama_model = "nomic-embed-text"
embedding_dim = 384
similarity_threshold = 0.2
index_path = "~/.openjarvis/pc_vectors.faiss"

[pc_intelligence.limits]
max_results = 50
max_context_chars = 12000
max_graph_depth = 3
```

`embedding_backend = "auto"` tries Ollama, then sentence-transformers, then the
deterministic hash fallback. Embedding models are loaded **lazily** on first
semantic use; metadata-only queries never construct an embedder.

## 6. Partial results are explicit

When a limit is hit, the caller gets a normal result plus:

```python
result.metadata["truncated"] is True
result.metadata["warnings"] == ["limited to 50 results", ...]
```

The pipeline never silently reports "not found" because a cap was reached.

## 7. Graceful degradation

- No FAISS / no embeddings → lexical + graph still work.
- No FTS rows → semantic + graph still work.
- No Ollama → `auto` falls back to a local sentence-transformers model if
  importable, otherwise the hash embedder. The hash embedder is a fallback,
  not a quality semantic model, and is labelled as such in metadata.

## 8. Tests

- `tests/pc_intelligence/test_hybrid.py` — RRF fusion and boosts.
- `tests/pc_intelligence/test_pipeline.py` — query understanding, seed
  resolution, policy filtering, expansion.
- `tests/pc_intelligence/test_vector_index.py` — FAISS mapping and rebuild.
- `tests/pc_intelligence/test_tool_integration.py` — `semantic_search`
  answers from the graph.
