"""PC Intelligence configuration dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


@dataclass(slots=True)
class FilesystemSearchConfig:
    """Configuration for filesystem search operations."""

    # Directories and patterns to exclude from search
    search_exclusions: List[str] = field(default_factory=lambda: [
        "node_modules", ".git", ".venv", "__pycache__",
        "*.pyc", "*.pyo", "*.pyd", ".DS_Store",
        "Thumbs.db", "*.log", "*.tmp", "*.temp",
        "AppData/Local/Temp", "Windows/Temp",
        "Program Files", "Program Files (x86)",
        "System Volume Information", "$Recycle.Bin",
        ".pytest_cache", ".mypy_cache", ".ruff_cache",
        "dist", "build", "*.egg-info", ".coverage",
        "htmlcov", ".tox", ".nox", "venv", "env",
        ".vscode", ".idea", "*.swp", "*.swo",
    ])

    # Maximum directory traversal depth
    max_search_depth: int = 10

    # Maximum number of results to return
    max_search_results: int = 100

    # Timeout for search operations (seconds)
    search_timeout_seconds: int = 30

    # Allowed root directories for search (empty = use config security.allowed_dirs)
    allowed_search_roots: List[str] = field(default_factory=list)


@dataclass(slots=True)
class ProjectDetectionConfig:
    """Configuration for project detection."""

    # Directories to scan for projects
    project_scan_dirs: List[str] = field(default_factory=lambda: [
        "~/Desktop", "~/Documents", "~/Downloads",
        "~/Projects", "~/dev", "~/code", "~/workspace"
    ])

    # Enable automatic project detection
    project_detection_enabled: bool = True

    # Maximum depth for project scanning
    max_project_scan_depth: int = 5

    # Minimum files to consider a directory a project
    min_project_files: int = 3


@dataclass(slots=True)
class DocumentParsingConfig:
    """Configuration for document parsing."""

    # Enable document parsers
    document_parsers_enabled: bool = True

    # Maximum document size to parse (MB)
    max_document_size_mb: int = 50

    # Text chunking for large documents
    document_chunk_size: int = 1000
    document_chunk_overlap: int = 200

    # Supported extensions for parsing
    supported_extensions: List[str] = field(default_factory=lambda: [
        ".pdf", ".docx", ".doc", ".txt", ".md", ".rst",
        ".csv", ".xlsx", ".xls", ".json", ".yaml", ".yml",
        ".xml", ".log", ".py", ".js", ".ts", ".jsx", ".tsx",
        ".java", ".cpp", ".c", ".h", ".hpp", ".cs",
        ".go", ".rs", ".rb", ".php", ".swift", ".kt",
        ".sql", ".html", ".htm", ".css", ".scss", ".sass",
        ".config", ".ini", ".cfg",
        ".toml", ".sh", ".bat", ".ps1", ".dockerfile",
    ])


@dataclass(slots=True)
class SemanticSearchConfig:
    """Configuration for semantic search."""

    # Enable semantic search
    semantic_search_enabled: bool = True

    # Embedding model to use
    embedding_model: str = "all-MiniLM-L6-v2"

    # Batch size for embedding generation
    embedding_batch_size: int = 32

    # FAISS index file path
    faiss_index_path: str = "~/.openjarvis/semantic_index.faiss"

    # SQLite metadata database path
    metadata_db_path: str = "~/.openjarvis/semantic_metadata.db"

    # Auto-index on startup
    auto_index_on_startup: bool = False

    # Incremental index update interval (minutes)
    incremental_index_interval_minutes: int = 60

    # Maximum results for semantic search
    max_semantic_results: int = 20

    # Similarity threshold (0-1)
    similarity_threshold: float = 0.3

    # Extensions the legacy indexer may parse. Mirrors document parsing and
    # deliberately excludes .env and other credential files.
    supported_extensions: List[str] = field(
        default_factory=lambda: list(DocumentParsingConfig().supported_extensions)
    )
    document_chunk_size: int = 1000
    document_chunk_overlap: int = 200


@dataclass(slots=True)
class SystemMonitoringConfig:
    """Configuration for system monitoring."""

    # Enable system monitoring
    monitoring_enabled: bool = True

    # Maximum processes to return in listings
    process_limit: int = 20

    # Update interval for cached metrics (seconds)
    cache_ttl_seconds: int = 5


@dataclass(slots=True)
class IndexingServiceConfig:
    """Configuration for background indexing service."""

    # Enable background indexing service
    indexing_service_enabled: bool = False

    # Cron schedule for incremental updates
    indexing_schedule: str = "0 */6 * * *"  # Every 6 hours

    # Directories to index (relative to user home or absolute)
    index_directories: List[str] = field(default_factory=lambda: [
        "~/Desktop", "~/Documents", "~/Downloads",
        "~/Projects", "~/dev", "~/code"
    ])

    # Maximum files to index per batch
    batch_size: int = 100

    # CPU throttle (0-100, percentage of CPU to use)
    cpu_throttle_percent: int = 50

    # Periodic reconciliation interval; do not rely on file notifications
    reconcile_interval_minutes: int = 15

    # Embed new/changed chunks after a scan when an embedder is configured
    embed_on_scan: bool = True

    # PC knowledge graph database
    graph_db_path: str = "~/.openjarvis/knowledge_graph.db"


@dataclass(slots=True)
class SecurityPolicyConfig:
    """Configuration for the PC Intelligence policy boundary.

    ``allowed_roots`` is authoritative when set. When it is empty, the policy
    falls back to ``core.SecurityConfig.allowed_dirs`` and then to explicit
    ``extra_roots``. An empty result means *deny everything*; there is no
    home-directory fallback and ``project_scan_dirs`` is not an authority.
    """

    # Explicit roots approved for PC reads/indexing (empty = derive from config)
    allowed_roots: List[str] = field(default_factory=list)

    # Deny credential files and sensitive directories outright
    deny_sensitive: bool = True

    # Refuse paths that resolve outside an approved root
    deny_symlink_escape: bool = True

    # Follow junctions/symlinks only when the target stays inside a root
    follow_junctions: bool = False

    # Size ceilings
    max_read_bytes: int = 33_554_432       # 32 MiB
    max_index_bytes: int = 8_388_608       # 8 MiB per file

    # Scan budgets
    max_scan_files: int = 5_000
    max_scan_seconds: int = 60
    max_scan_depth: int = 10

    # Behaviour
    require_approval_for_index: bool = False
    store_denied_paths: bool = True
    redact_before_embedding: bool = True
    scan_injections: bool = True
    audit_access: bool = True


@dataclass(slots=True)
class RetrievalConfig:
    """Weights and limits for hybrid retrieval."""

    fts_weight: float = 1.0
    semantic_weight: float = 1.0
    graph_weight: float = 0.5
    freshness_weight: float = 0.1
    rrf_k: int = 60
    max_results: int = 50
    max_context_chars: int = 12_000
    max_graph_depth: int = 2

    # Semantic backend. "auto" tries Ollama, then sentence-transformers,
    # then the deterministic hash fallback.
    semantic_enabled: bool = True
    embedding_backend: str = "auto"  # auto | ollama | sentence-transformers | hash
    embedding_model: str = "all-MiniLM-L6-v2"
    ollama_model: str = "nomic-embed-text"
    ollama_url: str = "http://127.0.0.1:11434"
    embedding_dim: int = 384
    embedding_batch_size: int = 32
    index_path: str = "~/.openjarvis/pc_vectors.faiss"
    similarity_threshold: float = 0.2


@dataclass(slots=True)
class LimitsConfig:
    """Hard resource ceilings enforced by the scanner and retrieval layers."""

    max_concurrent_scans: int = 1
    max_files_per_batch: int = 200
    max_file_bytes: int = 33_554_432
    max_index_file_bytes: int = 8_388_608
    max_extract_seconds: float = 10.0
    max_embed_batch: int = 32
    max_graph_depth: int = 3
    max_results: int = 50
    max_context_chars: int = 12_000
    max_scan_seconds: float = 120.0
    max_rss_mb: int = 1_500


@dataclass(slots=True)
class PCIntelligenceConfig:
    """Main configuration for PC Intelligence subsystem."""

    filesystem: FilesystemSearchConfig = field(default_factory=FilesystemSearchConfig)
    project: ProjectDetectionConfig = field(default_factory=ProjectDetectionConfig)
    document: DocumentParsingConfig = field(default_factory=DocumentParsingConfig)
    semantic: SemanticSearchConfig = field(default_factory=SemanticSearchConfig)
    monitoring: SystemMonitoringConfig = field(default_factory=SystemMonitoringConfig)
    indexing: IndexingServiceConfig = field(default_factory=IndexingServiceConfig)
    security: SecurityPolicyConfig = field(default_factory=SecurityPolicyConfig)
    retrieval: RetrievalConfig = field(default_factory=RetrievalConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)


def load_pc_intelligence_config(
    config_dict: dict | PCIntelligenceConfig | None = None,
) -> PCIntelligenceConfig:
    """Load PC Intelligence configuration from dict, config, or defaults."""
    if config_dict is None:
        return PCIntelligenceConfig()

    # If it's already a PCIntelligenceConfig, return it directly
    if isinstance(config_dict, PCIntelligenceConfig):
        return config_dict

    # Otherwise, assume it's a dict
    return PCIntelligenceConfig(
        filesystem=FilesystemSearchConfig(**config_dict.get("filesystem", {})),
        project=ProjectDetectionConfig(**config_dict.get("project", {})),
        document=DocumentParsingConfig(**config_dict.get("document", {})),
        semantic=SemanticSearchConfig(**config_dict.get("semantic", {})),
        monitoring=SystemMonitoringConfig(**config_dict.get("monitoring", {})),
        indexing=IndexingServiceConfig(**config_dict.get("indexing", {})),
        security=SecurityPolicyConfig(**config_dict.get("security", {})),
        retrieval=RetrievalConfig(**config_dict.get("retrieval", {})),
        limits=LimitsConfig(**config_dict.get("limits", {})),
    )
