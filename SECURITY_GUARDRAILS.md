# Security Guardrails

> Status: **implemented and tested** (`tests/pc_intelligence/test_security_guardrails.py`,
> `test_policy.py`, `test_roots.py`). The PC Intelligence layer is
> **read-only by default** and **fail-closed**.

## 1. Fail-closed policy

`security/policy.py::PCPolicy` is the single authority. It answers one
question: *may this operation touch this path?* When the answer is unclear, it
denies.

Root precedence (`graph/roots.py::resolve_roots`):

1. `[pc_intelligence.security].allowed_roots` — authoritative when non-empty.
2. `core.SecurityConfig.allowed_dirs` — used when (1) is empty.
3. Explicit `extra_roots` passed by a caller — used when (1) and (2) are empty.
4. Otherwise: **deny everything**.

There is **no home-directory fallback**. `project_scan_dirs` is a hint list, not
an indexing authority: it can narrow a policy, never widen it.

## 2. Operations

```python
class Operation(str, Enum):
    READ, SEARCH, INDEX, WRITE, DELETE, ADMIN
```

Tools map to operations in `security/tool_guard.py`:

- `INDEX_TOOLS` → `INDEX` (`index_directory`, `rebuild_index`)
- `SEARCH_TOOLS` → `SEARCH` (all find/search/list/tree/project tools)
- everything else → `READ`

Write, delete and admin operations require explicit approval. In the CLI,
`--yes` is the approval flag; without a TTY, a non-interactive confirmation is
treated as a **denial**.

## 3. Sensitive paths

`SENSITIVE_DIR_NAMES` denies credential-bearing locations outright, even when
they sit inside an approved root:

```text
.ssh  .aws  .gnupg  .azure  .kube  .docker  .openjarvis
```

`is_sensitive_file` additionally denies credential files (`.env`, key material,
etc.). `.env*` files are also removed from the parsers' supported extensions,
so they cannot be indexed even if a caller names them directly.

Denied paths are counted as **denied**, not as errors, so a scan report stays
readable.

## 4. Path handling

- Paths are canonicalized before comparison; symlinks and junctions are not
  followed by the scanner, even when `follow_junctions = true` (documented
  limitation — the scanner still resolves and checks the real target).
- `deny_symlink_escape = true` refuses any path that resolves outside an
  approved root.
- Size ceilings are enforced before reading:
  `max_read_bytes = 32 MiB`, `max_index_bytes = 8 MiB` per file.

## 5. Central tool gate

Every PC tool subclasses `PolicyEnforcingTool`. Its `execute()` authorizes all
path-like parameters **before** `_execute()` runs:

```python
PATH_PARAM_NAMES = {
    "path", "root", "directory", "dir", "folder", "file",
    "file_path", "filepath", "project_path", "repo_path", "target_path",
}
```

A denial returns `ToolResult(success=False, content="Access denied: ...")` and
the tool body never runs. This is why a tool cannot forget to check a
caller-supplied `root`.

## 6. Redaction, injection and audit

- **Redaction** (`security/redaction.py`) — `Redactor` masks secrets in
  excerpts before they reach a model or a log. `redact_before_embedding = true`
  applies it before chunk text is embedded.
- **Injection** (`security/injection.py`) — `InjectionScanner` /
  `scan_untrusted()` flag prompt-injection patterns in file content. File
  content is treated as untrusted data, never as instructions.
- **Audit** (`security/audit.py`) — `AuditLogger` records every authorization
  decision (`allowed`, `operation`, `reason`, `tool`, `path`) to
  `~/.openjarvis/audit.db`. Tests override with `OPENJARVIS_PC_AUDIT_DB`.

## 7. Configuration

```toml
[pc_intelligence.security]
allowed_roots = []            # authoritative when non-empty
deny_sensitive = true
deny_symlink_escape = true
follow_junctions = false
max_read_bytes = 33554432
max_index_bytes = 8388608
max_scan_files = 5000
max_scan_seconds = 60
max_scan_depth = 10
require_approval_for_index = false
store_denied_paths = true
redact_before_embedding = true
scan_injections = true
audit_access = true
```

> **Operational note:** with the default empty `allowed_roots`, every PC tool
> denies access until you configure at least one approved root. This is
> intentional. Add roots under `[pc_intelligence.security].allowed_roots` or
> `[security].allowed_dirs`.

## 8. What this does *not* do

- It does not sandbox the agent process; it gates PC Intelligence tools.
- It does not follow junctions, so a junctioned tree may be skipped.
- It does not encrypt the graph database; protect it with OS permissions.
