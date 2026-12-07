# JARVIS X — PC Intelligence System Implementation Plan

## Phase 1: Codebase Inspection ✓ COMPLETED

### Key Architecture Findings:

**Agent Orchestration:**
- `OrchestratorAgent` in `src/openjarvis/agents/orchestrator.py` - multi-turn agent with tool-calling loop
- Supports `function_calling` (default) and `structured` modes
- Uses `ToolExecutor` for dispatch with governance hooks, rate limiting, capability checks, taint tracking

**Tool Registry:**
- `@ToolRegistry.register("name")` decorator pattern in `src/openjarvis/tools/_stubs.py`
- `BaseTool` ABC with `spec` property and `execute()` method
- `ToolSpec` dataclass with metadata (description, parameters, category, timeout, capabilities)

**Shell Execution:**
- `ShellExecTool` in `src/openjarvis/tools/shell_exec.py`
- Uses Rust bridge when available, falls back to `subprocess.run(shell=True)`
- Sanitized environment, timeout handling, output truncation
- **Known issue**: PowerShell commands with double quotes get mangled by Rust bridge

**Filesystem Tools:**
- `FileReadTool` / `FileWriteTool` in `src/openjarvis/tools/file_read.py` and `file_write.py`
- Path validation via `allowed_dirs` from config
- Sensitive file blocking via `security.file_policy`

**Configuration:**
- `JarvisConfig` in `src/openjarvis/core/config.py` with hardware detection
- TOML config at `~/.openjarvis/config.toml`
- Engine recommendation (ollama for CPU, vllm for NVIDIA datacenter, mlx for Apple)

**Ollama Integration:**
- `OllamaEngine` in `src/openjarvis/engine/ollama.py`
- Native HTTP API client with tool calling support
- Handles Qwen3 control tokens (/think, /no_think)

**CLI Entry Point:**
- `jarvis ask` in `src/openjarvis/cli/ask.py`
- `_build_tools()` instantiates tools from names with config injection
- Memory, skills, MCP tools loaded dynamically

---

## Phase 2-10: Implementation Roadmap

### Phase 2: Fix Tool Execution & Filesystem Access
- [ ] Fix PowerShell command parsing in shell_exec (Rust bridge quote mangling)
- [ ] Create Windows-native command wrapper tools
- [ ] Add proper path handling with pathlib

### Phase 3: Filesystem Intelligence Tools
New tools in `src/openjarvis/pc_intelligence/tools/`:
- [ ] `find_file` - Find files by name/pattern
- [ ] `find_folder` - Find directories by name/pattern
- [ ] `search_files` - Search file content (grep-like)
- [ ] `list_directory` - List directory contents with metadata
- [ ] `get_file_metadata` - Get file stats (size, dates, permissions)
- [ ] `get_recent_files` - Recently modified files
- [ ] `find_large_files` - Files exceeding size threshold
- [ ] `find_duplicate_files` - Duplicate detection by hash
- [ ] `get_directory_tree` - Tree structure of directory

### Phase 4: Project Intelligence Engine
New module `src/openjarvis/pc_intelligence/project/`:
- [ ] `detect_projects` - Scan for software projects
- [ ] `inspect_project` - Deep project analysis
- [ ] `analyze_project_structure` - Directory structure analysis
- [ ] `analyze_dependencies` - Requirements, package.json, Cargo.toml parsing
- [ ] `identify_entry_points` - Main files, scripts, CLI entry points
- [ ] `inspect_git_repository` - Git status, remotes, branches
- [ ] `generate_project_summary` - Human-readable project overview
- [ ] `explain_project_architecture` - Architecture explanation

### Phase 5: Document Intelligence Engine
New module `src/openjarvis/pc_intelligence/document/`:
- [ ] PDF parser (pypdf)
- [ ] DOCX parser (python-docx)
- [ ] DOC parser (antiword/libreoffice)
- [ ] CSV/Excel parser (pandas/openpyxl)
- [ ] JSON/YAML/XML parsers
- [ ] Source code analyzers (AST-based for Python, JS/TS)
- [ ] Log file analyzer
- [ ] Chunking for large documents

### Phase 6: Semantic Search & Indexing
New module `src/openjarvis/pc_intelligence/semantic/`:
- [ ] Embedding generation (sentence-transformers, all-MiniLM-L6-v2)
- [ ] FAISS vector index
- [ ] SQLite metadata store
- [ ] Incremental indexing with file modification tracking
- [ ] Semantic similarity search with metadata filtering
- [ ] Result ranking

### Phase 7: System Monitoring Engine
New module `src/openjarvis/pc_intelligence/monitoring/`:
- [ ] CPU usage (psutil)
- [ ] RAM usage (psutil)
- [ ] Disk usage (psutil)
- [ ] Running processes (psutil)
- [ ] Network interfaces (psutil)
- [ ] Battery status (psutil)
- [ ] System uptime (psutil)
- [ ] OS information (platform)

### Phase 8: Integration with Orchestrator
- [ ] Register all new tools in ToolRegistry
- [ ] Update default tool list in config.toml
- [ ] Update system prompt for PC intelligence capabilities
- [ ] Add configuration sections for new features

### Phase 9: Testing
- [ ] Unit tests for each new tool
- [ ] Integration tests with orchestrator
- [ ] Performance tests for indexing/search
- [ ] Windows-specific tests

### Phase 10: Documentation
- [ ] PC_INTELLIGENCE.md
- [ ] Update PROJECT_STRUCTURE.md
- [ ] Configuration documentation
- [ ] Example conversations

---

## New Dependencies Required

```toml
# In pyproject.toml optional-dependencies
pc-intelligence = [
    "psutil>=5.9",           # System monitoring
    "pypdf>=4.0",            # PDF parsing
    "python-docx>=1.0",      # DOCX parsing
    "pandas>=2.0",           # CSV/Excel
    "openpyxl>=3.1",         # Excel
    "pyyaml>=6.0",           # YAML
    "sentence-transformers>=2.2",  # Embeddings
    "faiss-cpu>=1.7",        # Vector search
    "rank-bm25>=0.2.2",      # BM25 fallback
    "pathspec>=0.12",        # Gitignore-style patterns
    "gitpython>=3.1",        # Git repository inspection
]
```

---

## Configuration Additions

```toml
[pc_intelligence]
# Filesystem search
search_exclusions = [
    "node_modules", ".git", ".venv", "__pycache__",
    "*.pyc", "*.pyo", "*.pyd", ".DS_Store",
    "Thumbs.db", "*.log", "*.tmp", "*.temp",
    "AppData/Local/Temp", "Windows/Temp",
    "Program Files", "Program Files (x86)",
    "System Volume Information", "$Recycle.Bin"
]
max_search_depth = 10
max_search_results = 100
search_timeout_seconds = 30

# Project detection
project_scan_dirs = ["~/Desktop", "~/Documents", "~/Downloads", "~/Projects", "~/dev", "~/code"]
project_detection_enabled = true

# Document parsing
document_parsers_enabled = true
max_document_size_mb = 50
document_chunk_size = 1000
document_chunk_overlap = 200

# Semantic search
semantic_search_enabled = true
embedding_model = "all-MiniLM-L6-v2"
embedding_batch_size = 32
faiss_index_path = "~/.openjarvis/semantic_index.faiss"
metadata_db_path = "~/.openjarvis/semantic_metadata.db"
auto_index_on_startup = false
incremental_index_interval_minutes = 60

# System monitoring
monitoring_enabled = true
process_limit = 20

# Indexing service
indexing_service_enabled = false
indexing_schedule = "0 */6 * * *"  # Every 6 hours
```

---

## File Structure After Implementation

```
src/openjarvis/
├── pc_intelligence/
│   ├── __init__.py
│   ├── config.py                 # PC Intelligence config dataclasses
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── filesystem.py         # All filesystem tools
│   │   ├── project.py            # Project detection/inspection tools
│   │   ├── document.py           # Document parsing tools
│   │   ├── semantic.py           # Semantic search tools
│   │   └── monitoring.py         # System monitoring tools
│   ├── project/
│   │   ├── __init__.py
│   │   ├── detector.py           # Project detection logic
│   │   ├── analyzer.py           # Project analysis
│   │   ├── dependencies.py       # Dependency parsing
│   │   └── git.py                # Git inspection
│   ├── document/
│   │   ├── __init__.py
│   │   ├── parsers.py            # Document parsers
│   │   ├── chunker.py            # Text chunking
│   │   └── analyzer.py           # Document analysis
│   ├── semantic/
│   │   ├── __init__.py
│   │   ├── embedder.py           # Embedding generation
│   │   ├── index.py              # FAISS index
│   │   ├── metadata.py           # SQLite metadata store
│   │   └── search.py             # Semantic search
│   ├── monitoring/
│   │   ├── __init__.py
│   │   └── collector.py          # System metrics collection
│   └── indexing/
│       ├── __init__.py
│       ├── service.py            # Background indexing service
│       └── scheduler.py          # Incremental update scheduler
├── tools/
│   ├── __init__.py               # Register new tools
│   └── ...
└── cli/
    └── ask.py                    # Update tool loading
```

---

## Implementation Order

1. **Create pc_intelligence module structure** + config
2. **Filesystem tools** (highest impact, immediate utility)
3. **Project detection** (builds on filesystem)
4. **Document parsing** (needed for semantic search)
5. **Semantic search** (depends on document parsing)
6. **System monitoring** (independent)
7. **Indexing service** (depends on semantic search)
8. **Integration** (register tools, update prompts, config)
9. **Tests**
10. **Documentation**

---

## Success Criteria

- [ ] `jarvis ask "Find my Web3Task folder"` returns actual path
- [ ] `jarvis ask "How much RAM is available?"` returns real measurement
- [ ] `jarvis ask "Explain my Web3Task project"` provides architecture overview
- [ ] `jarvis ask "Find documents about deepfake audio"` returns semantic matches
- [ ] All tools return structured `ToolResult` with success/error classification
- [ ] No false positives (never claim file found unless tool returned it)
- [ ] Respects security boundaries (sensitive files, allowed dirs)
- [ ] CPU/memory efficient on i5-1135G7 with 20GB RAM