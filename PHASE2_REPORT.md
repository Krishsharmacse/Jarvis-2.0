# PHASE 2 REPORT — Graph Service

> Status: **complete**. 47 tests pass (35 new + 12 legacy). No real user data
> was migrated; the production `~/.openjarvis/knowledge_graph.db` has not been
> created yet.

## 1. What was built

New package: `src/openjarvis/pc_intelligence/graph/`

| File | Purpose |
|---|---|
| `__init__.py` | Public exports (store, models, errors) |
| `errors.py` | Typed failures: schema, version, conflict, not-found, corruption, denied |
| `identity.py` | Deterministic entity IDs and path canonicalisation |
| `models.py` | `Entity`, `Relationship`, `FileMetadata`, `Chunk`, `Symbol`, `GraphResult`, `SearchHit` |
| `schema.py` | DDL, fresh creation, v0→v1 migration, backups, integrity checks |
| `store.py` | `GraphStore`: typed CRUD, bounded traversal, FTS, chunks, symbols, embeddings, scan state |

Tests: `tests/pc_intelligence/` (7 files, 35 tests).

## 2. Implemented API

### Entities and edges

```python
store.upsert_entity(Entity(...))          # idempotent; preserves created_at
store.get_entity(entity_id)
store.get_entity_by_path(path)
store.find_entities(name_contains=..., entity_type=..., path_prefix=...)
store.delete_entity(entity_id, cascade=True)
store.delete_subtree(entity_id)
store.rename_entity(entity_id, new_path, cascade_children=True)

store.upsert_relationship(Relationship(...))   # unique (source, target, type)
store.get_relationship(source_id, target_id, relation_type)
store.get_related_entities(entity_id, relation_types=..., direction=...)
```

### Traversal (always bounded)

```python
store.get_children(entity_id, limit=...)
store.get_parent(entity_id)
store.traverse_graph(entity_id, max_depth=2, relation_types=[...],
                     direction="out"|"in"|"both", limit=100)
store.get_dependencies(entity_id, transitive=False, max_depth=3)
store.get_dependents(entity_id, transitive=False, max_depth=3)
store.get_project_graph(project_id, max_depth=3)
store.find_related_files(query, entity_id=None)
```

### Content, symbols, vectors, scan state

```python
store.replace_chunks(entity_id, chunks)   # transactional; FTS triggers fire
store.search_fts(query, limit=20)         # bm25 + snippet
store.upsert_symbol(symbol); store.get_symbols(entity_id)
store.set_embedding(...); store.get_pending_embeddings(); store.update_vector_id(...)
store.begin_scan(); store.record_scan_error(...); store.finish_scan(...)
store.get_index_state(key); store.set_index_state(key, value)
store.get_graph_statistics(); store.integrity_check()
```

## 3. Correctness properties verified by tests

| Property | Test |
|---|---|
| Fresh DB creates all 11 tables + FTS + triggers, `user_version=1` | `test_fresh_schema_creates_every_table` |
| Reopen is idempotent | `test_reopen_is_idempotent` |
| Newer schema is refused, never downgraded | `test_version_newer_than_code_is_refused` |
| v0→v1 preserves entities, dedupes edges, drops orphans | `test_migration_from_legacy_v0` |
| Pre-migration backup exists | `test_migration_from_legacy_v0` |
| Second open does not re-migrate | `test_second_open_does_not_remigrate` |
| Upsert preserves `created_at` | `test_upsert_preserves_created_at` |
| Duplicate canonical path rejected | `test_duplicate_canonical_path_is_rejected` |
| Edge upsert is idempotent | `test_relationship_upsert_is_idempotent` |
| Cascade delete removes chunks, metadata, embeddings, edges, FTS rows | `test_delete_cascades_children_and_edges` |
| Non-cascade delete refuses a parent with children | `test_delete_without_cascade_refuses_children` |
| Rename keeps IDs and rewrites descendant paths | `test_rename_updates_paths_and_keeps_ids` |
| Traversal respects depth, direction, type filters, limits | `test_graph_traversal.py` |
| Cycles terminate | `test_traverse_terminates_on_cycle` |
| Transitive dependencies/dependents | `test_dependencies_direct_and_transitive`, `test_dependents` |
| FTS insert/replace/delete stay in sync | `test_graph_fts.py` |
| FTS query is safe for `C++`, `auth.ts` | `test_fts_query_is_safe_for_punctuation` |
| Embedding `vector_id` mapping and pending state | `test_embeddings_pending_and_update` |
| Scan errors recorded | `test_scan_state_and_errors` |

## 4. Test results

```
tests/pc_intelligence + tests/tools/test_knowledge_graph.py
47 passed in 0.98s
```

Storage baseline (unchanged from Phase 0):

```
tests/memory + tests/tools/test_knowledge_graph.py
7 failed, 268 passed, 8 skipped
```

The 7 failures are the pre-existing ones documented in
`IMPLEMENTATION_GAP_ANALYSIS.md` (Rust BM25 `delete`/`clear`, FAISS `db_path`
persistence). `tests/memory/test_embeddings.py` still cannot be collected
because of the `huggingface-hub` conflict (`D-09`), so it was excluded with
`--ignore` to run the rest.

Lint: `ruff check` passes on the new package, the new tests, and the modified
`knowledge_graph.py`.

## 5. Smoke transcript (temp DB only)

```
legacy db: 16384 bytes
migrated to v1 in 20.1 ms
integrity: {'integrity': 'ok', 'foreign_keys': [], 'fts': 'ok', 'ok': True}
legacy entities preserved: 2
duplicate edge collapsed: 1
traversal from server.ts: [('server.ts', 0), ('auth.ts', 1), ('db.ts', 2)]
dependencies of server.ts: ['auth.ts', 'db.ts']
dependents of db.ts: ['auth.ts', 'server.ts']
project graph: ['web3task', 'auth.ts', 'db.ts', 'server.ts']
fts hit: auth.ts | export function login(user, password) { /* [authentication] */ } | rank 0.0
stats: {'entities_total': 6, 'relations_total': 3, 'chunks_total': 1}
db size after: 163840 bytes
backup exists: True
```

`rank 0.0` is expected: BM25 is relative, and there is only one matching
document in this sample.

Reproduce with:

```powershell
cd "$env:LOCALAPPDATA\OpenJarvis\src"
$env:PYTHONPATH="$env:LOCALAPPDATA\OpenJarvis\src\src"
uv run python "$env:LOCALAPPDATA\Temp\opencode\phase2_smoke.py"
```

## 6. Changes to existing code

Only one existing file changed: `src/openjarvis/tools/storage/knowledge_graph.py`.

1. `PRAGMA foreign_keys = ON` on the connection.
2. `add_entity` uses `ON CONFLICT(entity_id) DO UPDATE` instead of
   `INSERT OR REPLACE`. `REPLACE` deletes the row first, which would
   cascade-delete graph children; the upsert also stops `created_at` from being
   reset.
3. `add_relation` updates an existing `(source, target, type)` edge before
   inserting, so it is idempotent both on v0 databases (no unique index) and on
   v1 databases (unique index).

The public API and the `kg_*` tools are unchanged; all 12 existing graph tests
pass.

## 7. Deliberate limitations

- `GraphStore(migrate=False)` on a v0 database will fail on read because the v1
  columns are absent. This flag is for tests/advanced use on a known-v1 file.
- `get_relationship` compares the normalised uppercase relation type; legacy
  lowercase edges written by the old class are still readable through
  `get_related_entities`/`traverse_graph` but not by exact-type lookup.
- No policy enforcement yet. Paths are not authorised in this phase; the
  `GraphDeniedError` type exists for Phase 3/6.
- No content extraction, embeddings, or scanner yet. `replace_chunks`,
  `set_embedding`, and `begin_scan` are the primitives those phases will call.
- The production database was not created. Nothing writes to
  `~/.openjarvis/knowledge_graph.db` until Phase 3/8 wiring.

## 8. Stop gate

Phase 2 is done. Phase 3 (bounded discovery + policy skeleton) is the next
step and **requires approval**. It will:

1. add `pc_intelligence/security/policy.py` with `Operation`/`Decision` and
   fail-closed root containment (the Phase 3 skeleton recommended in
   `PHASED_IMPLEMENTATION_PLAN.md §13`);
2. add `graph/roots.py` and `graph/scanner.py` using `os.scandir`, reparse-point
   skipping, budgets, and checkpoints;
3. write to the graph only through `GraphStore`;
4. ship tests before touching any real directory.

No real scan will run until the policy layer and its tests pass.
