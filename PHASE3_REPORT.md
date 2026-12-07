# PHASE 3 REPORT — Policy Boundary + Bounded Discovery

> Status: **complete**. 112 tests pass (100 new + 12 legacy). The production
> `~/.openjarvis/knowledge_graph.db` was **not** created, and no user file was
> read or written outside the test tree and a read-only scan of this
> repository's own `src/` directory.

## 1. What was built

| File | Purpose |
|---|---|
| `pc_intelligence/security/policy.py` | `Operation`, `Decision`, `PCPolicy`; fail-closed authorization |
| `pc_intelligence/security/__init__.py` | Public exports |
| `pc_intelligence/graph/roots.py` | `RootSet`, `resolve_roots`; approved-root precedence |
| `pc_intelligence/graph/chunking.py` | `TextChunk`, `chunk_text`; newline-aware, forward-progress splitting |
| `pc_intelligence/graph/scanner.py` | `ScanOptions`, `ScanReport`, `Scanner`; budgeted `os.scandir` walk |
| `tests/pc_intelligence/test_policy.py` | 24 policy tests |
| `tests/pc_intelligence/test_roots.py` | 12 root-resolution tests |
| `tests/pc_intelligence/test_chunking.py` | 12 chunking tests |
| `tests/pc_intelligence/test_scanner.py` | 18 scanner tests |

Existing files changed:

- `pc_intelligence/config.py`: new `SecurityPolicyConfig` sub-dataclass and
  `[pc_intelligence.security]` support in `load_pc_intelligence_config`.
- `pc_intelligence/__init__.py`: export `SecurityPolicyConfig`.
- `graph/errors.py`: `ScanInProgressError`, `NoApprovedRootsError`.
- `graph/identity.py`: `normalize_root`, `is_within`.
- `graph/store.py`: `begin_scan(scan_id=...)` accepts a caller-supplied ID.
- `graph/__init__.py`: export new errors, chunking, roots.

## 2. Security model

Every read, search, index, write, delete, execute, and network decision goes
through `PCPolicy.authorize`. Denials are the default.

| Condition | Result |
|---|---|
| No approved roots | **deny** (`no approved roots configured`) |
| Path outside every approved root | **deny** |
| Sibling with a shared prefix (`root` vs `root2`) | **deny** (`is_within` boundary check) |
| `..` traversal escaping the root | **deny** |
| Sensitive filename (`.env`, `*.pem`, `id_rsa`, ...) | **deny** |
| Sensitive directory component (`.ssh`, `.aws`, `.openjarvis`, ...) | **deny** |
| Symlink / Windows reparse point | **deny** unless `follow_junctions` |
| Unknown operation string | **deny** |
| Read above `max_read_bytes` | **deny** |
| Index above `max_index_bytes` | **deny** |
| `WRITE` / `DELETE` without approval callback | **deny** |
| `EXECUTE` / `NETWORK` without approval callback | **deny** |
| `INDEX` with `require_approval_for_index` and no approval | **deny** |

`authorize_metadata` deliberately ignores size limits so the graph can record
that an oversized or denied file exists without reading it. It still enforces
root containment, reparse-point denial, and sensitivity.

Audit callbacks receive every decision, including denials. A failing audit
callback can never turn a denial into an allow.

## 3. Root resolution (no home fallback)

`resolve_roots` precedence:

1. `[pc_intelligence.security] allowed_roots` — authoritative when set; each
   root must be inside `[security] allowed_dirs` if that list is non-empty.
2. `[security] allowed_dirs` — used when the PC list is empty.
3. Explicit `extra_roots` (for example a future CLI `--root`) — become the
   authority only when nothing is configured.
4. Otherwise: **no roots, scanning disabled**.

`project_scan_dirs` is intentionally not an authority. Its defaults are
`~/Desktop`, `~/Documents`, and similar home paths; an indexer must never start
walking a home directory because of a default. A test asserts that
`PCPolicy.from_config(PCIntelligenceConfig())` has zero roots.

Non-existent roots are dropped with a warning; files passed as roots are
dropped; nested roots collapse to the shallowest; duplicates are merged.

## 4. Scanner behaviour

- Uses `os.scandir` (no shell, no recursion helper), one directory at a time.
- Writes only through `GraphStore`; never modifies, moves, or deletes files.
- Creates `directory` and `file` entities with deterministic path-derived IDs.
- Extracts text only for a conservative extension allowlist and only below
  `max_index_bytes`; everything else gets a metadata row with
  `index_status = "metadata"`.
- Skips binary content (`NUL` in the first 4 KiB) without failing.
- Excludes `node_modules`, `.git`, `.venv`, caches, build output, and the
  default `search_exclusions` patterns. Fragment rules are applied **relative
  to the scan root**, so an approved root living under `%TEMP%` or a folder
  named `Windows` is not blanket-excluded.
- Never follows symlinks or junctions; reparse points are recorded and skipped.
- Enforces depth, file-count, and wall-clock budgets. A partial scan is
  reported as `truncated` or `cancelled`, never as complete.
- Records denied paths (with `index_status = "denied"`) unless
  `store_denied_paths = false`. Denials count in `denied_count`, not in
  `error_count`.
- Writes checkpoints (`scan_cursor`, `scan_heartbeat`) every
  `checkpoint_every` files and at the end of each directory.
- Uses a heartbeat-based single-writer lock; a stale lock is reclaimed.
- Second scan skips files whose size and mtime are unchanged.

## 5. Test results

```
tests/pc_intelligence + tests/tools/test_knowledge_graph.py
112 passed in 2.25s
```

100 new tests:

- policy: containment, sibling prefixes, `..`, no-roots denial, sensitive
  names and directories, reparse points, write/delete/execute/network
  approval, index approval, size limits, metadata exemption, audit, audit
  failure isolation, unknown operations.
- roots: default-deny, PC vs platform precedence, intersection, explicit
  roots, nested collapse, duplicates, missing/file roots, `must_exist=False`.
- chunking: empty/whitespace input, line numbers, newline preference,
  overlap and forward progress, invalid arguments.
- scanner: metadata + content indexing, directory entities, sensitive-file
  denial, hidden denied paths, excluded directories, binary files,
  incremental second scan, re-index on modification, file budget,
  cancellation, checkpoints, missing roots, out-of-policy root, concurrent
  scan rejection, stale lock reclaim, report serialisation, chunk line
  numbers.

Storage baseline unchanged from Phase 0:

```
tests/memory + tests/tools/test_knowledge_graph.py (--ignore test_embeddings.py)
7 failed, 268 passed, 8 skipped
```

The same 7 pre-existing BM25/FAISS failures remain. `test_embeddings.py` still
cannot be collected because of the `huggingface-hub` conflict (`D-09`).

Lint: `ruff check` passes on `pc_intelligence/graph`, `pc_intelligence/security`,
`pc_intelligence/config.py`, `pc_intelligence/__init__.py`, and
`tests/pc_intelligence`. The older `pc_intelligence/tools/*` modules still
carry pre-existing lint debt that is out of scope for this phase.

## 6. Smoke transcript (final code)

Temporary project tree (5 files, 3 content files, one `.env`, one
`node_modules`):

```
default config roots: ()
default config read allowed: False | no approved roots configured
outside root denied: True
.env denied: True
scan report: files_seen=4 dirs_seen=2 metadata=3 content=3
             denied=1 unchanged=0 errors=0 skipped=1
             truncated=false cancelled=false stop=completed
first scan: 44.9 ms
entities: 7 | by type: {'file': 4, 'directory': 3}
chunks: 3 | scan errors: 1
fts: [('auth.ts', '... [authentication] ...'),
      ('guide.md', '# Guide\r\nHow [authentication] works.')]
.env indexed: denied
node_modules skipped: True
second scan: 11.9 ms | unchanged: 3 | new content: 0 | metadata: 0
```

The one `scan_errors` row is the recorded `.env` denial (diagnostic, not an
error); `error_count` is 0.

Read-only scan of this repository's `src/` into a throwaway DB:

```
repo scan: 11.73 s | files: 976 | dirs: 91 | content: 974
           denied: 1 | errors: 0 | stop: completed
repo entities: 1068 | chunks: 9681 | db bytes: 16,502,784
repo fts 'CapabilityPolicy': ['__init__.py', 'capabilities.py',
                              'protocols.py', '__init__.py', 'bundles.py']
```

The single denial is `core/credentials.py`, matched by the existing
`credentials.*` sensitivity pattern. Across three runs the same scan took
11.7 s, 11.7 s, and 22.5 s, so treat throughput as roughly 40–85 files/s on
this machine (i5-1135G7, warm vs cold cache/AV). The 16.5 MB database is
dominated by 9.7k text chunks.

Reproduce:

```powershell
cd "$env:LOCALAPPDATA\OpenJarvis\src"
$env:PYTHONPATH="$env:LOCALAPPDATA\OpenJarvis\src\src"
uv run python "$env:LOCALAPPDATA\Temp\opencode\phase3_smoke.py"
```

## 7. Configuration

Nothing scans until roots are approved. To enable indexing later, add to
`~/.openjarvis/config.toml`:

```toml
[pc_intelligence.security]
allowed_roots = ["C:/Users/godof/Desktop", "C:/Users/godof/Projects"]
deny_sensitive = true
deny_symlink_escape = true
follow_junctions = false
max_scan_files = 5000
max_scan_seconds = 60
max_scan_depth = 10
require_approval_for_index = false
store_denied_paths = true
```

`follow_junctions` is a policy capability; the Phase 3 scanner still skips
reparse points unconditionally.

## 8. Deliberate limitations

- No deletion reconciliation: a file removed from disk keeps its graph row
  until Phase 5.
- No project detection, symbol extraction, imports, embeddings, or semantic
  search. The scanner only records files, directories, metadata, and text
  chunks.
- No tool wiring: the 32 `pc_*` tools do not call the policy or the graph yet.
  That is Phase 7/8.
- No injection scanning, redaction, or `AuditLogger` emission. Hooks exist in
  `PCPolicy` (approval/audit callbacks); Phase 6 completes them.
- The scanner does not follow junctions even when `follow_junctions = true`.
- Content extraction is extension-based and UTF-8/cp1252 only; PDFs and
  Office documents still use the existing document tools.
- Denied sensitive files are still recorded in `scan_errors` for diagnostics;
  `error_count` excludes them.

## 9. Stop gate

Phase 3 is done. Phase 4 (project + code-structure extraction) is next and
**requires approval**. It will:

1. detect projects (manifest/language signals) and create `project` entities;
2. parse imports/symbols with stdlib `ast` for Python and conservative regex
   for JS/TS, writing `IMPORTS`/`DEFINES` edges with line and confidence;
3. keep all writes inside `GraphStore` and all reads behind `PCPolicy`;
4. ship parser tests against fixture trees before scanning any real project.

No real user directory will be scanned until the Phase 4 parser tests pass.
