"""PC Intelligence filesystem tools.

Provides natural-language filesystem operations for finding files, folders,
searching content, and getting metadata.
"""

from __future__ import annotations

import fnmatch
import hashlib
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.pc_intelligence.config import FilesystemSearchConfig, load_pc_intelligence_config
from openjarvis.pc_intelligence.graph.identity import is_within
from openjarvis.pc_intelligence.security.tool_guard import (
    PolicyEnforcingTool,
    allowed_roots,
)
from openjarvis.tools._stubs import ToolSpec


# Default config instance
_DEFAULT_CONFIG = load_pc_intelligence_config().filesystem


def _config_for(tool) -> FilesystemSearchConfig:
    """Return the tool's config, falling back to the loaded defaults."""
    return _get_config(getattr(tool, "_config", None))


def _get_config(config=None) -> FilesystemSearchConfig:
    """Get filesystem search config."""
    # If config is passed and is already a FilesystemSearchConfig, use it directly
    if config is not None and hasattr(config, 'search_exclusions') and hasattr(config, 'max_search_depth'):
        return config
    # If config is a PCIntelligenceConfig, extract filesystem
    if config is not None and hasattr(config, 'filesystem'):
        return config.filesystem
    
    # Fall back to loading from main config
    try:
        from openjarvis.core.config import load_config
        main_config = load_config()
        if hasattr(main_config, 'pc_intelligence') and main_config.pc_intelligence:
            return main_config.pc_intelligence.filesystem
    except Exception:
        pass
    return _DEFAULT_CONFIG


def _resolve_path(path: str) -> Path:
    """Resolve a path string to an absolute Path, expanding user home."""
    return Path(path).expanduser().resolve()


def _is_excluded(path: Path, exclusions: List[str]) -> bool:
    """Check if a path matches any exclusion pattern."""
    path_str = str(path).replace("\\", "/")  # Normalize for matching
    path_name = path.name
    # Get path components for component-wise matching
    path_parts = path_str.split("/")
    
    for pattern in exclusions:
        # Normalize pattern
        pattern_norm = pattern.replace("\\", "/")
        
        # 1. Match full path
        if fnmatch.fnmatch(path_str, pattern_norm):
            return True
        # 2. Match just the name
        if fnmatch.fnmatch(path_name, pattern_norm):
            return True
        # 3. Match as path component (e.g., "AppData" matches "C:/Users/godof/AppData")
        if pattern_norm in path_parts:
            return True
        # 4. Match with **/pattern for nested paths
        if fnmatch.fnmatch(path_str, f"**/{pattern_norm}"):
            return True
        # 5. Match pattern against any parent directory name
        for part in path_parts:
            if fnmatch.fnmatch(part, pattern_norm):
                return True
    return False


def _get_allowed_roots(config: FilesystemSearchConfig) -> List[Path]:
    """Return the policy-approved roots for search.

    There is no home-directory fallback: an empty policy means an empty list,
    and the calling tool reports that no roots are approved.
    """
    roots: List[Path] = []
    for root in allowed_roots():
        try:
            roots.append(_resolve_path(root))
        except Exception:
            pass
    return roots


def _get_project_roots() -> List[Path]:
    """Project detection roots are the policy-approved roots.

    ``project_scan_dirs`` is a hint list, not an authority: it can only narrow
    the policy, never widen it.
    """
    try:
        return [Path(root) for root in allowed_roots()]
    except Exception:
        return []


def _walk_filtered(root: Path, config: FilesystemSearchConfig, max_depth: Optional[int] = None, timeout_seconds: Optional[float] = None) -> Generator[Path, None, None]:
    """Walk a directory tree, yielding files while respecting exclusions and depth limits."""
    import time
    max_depth = max_depth or config.max_search_depth
    root = root.resolve()
    start_time = time.time()
    timed_out = False
    
    def _walk(current: Path, depth: int):
        nonlocal timed_out
        if timed_out or depth > max_depth:
            return
        if timeout_seconds and (time.time() - start_time) > timeout_seconds:
            timed_out = True
            return
        try:
            for entry in current.iterdir():
                if timed_out:
                    return
                if _is_excluded(entry, config.search_exclusions):
                    continue
                if entry.is_file():
                    yield entry
                elif entry.is_dir():
                    # Check if directory itself is excluded
                    if not _is_excluded(entry, config.search_exclusions):
                        yield from _walk(entry, depth + 1)
        except (PermissionError, OSError):
            # Skip inaccessible directories
            pass
    
    yield from _walk(root, 0)


def _matches_pattern(path: Path, pattern: str) -> bool:
    """Check if a path matches a glob pattern."""
    name = path.name
    # Match against name and full path
    return fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(str(path), pattern)


def _format_size(size_bytes: int) -> str:
    """Format bytes as human-readable string."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} PB"


def _format_time(timestamp: float) -> str:
    """Format timestamp as human-readable string."""
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(timestamp))


@dataclass
class FileInfo:
    """Structured file information."""
    path: str
    name: str
    size_bytes: int
    size_human: str
    modified_time: float
    modified_time_str: str
    created_time: float
    created_time_str: str
    is_file: bool
    is_dir: bool
    extension: str
    permissions: str
    owner: str = ""


def _get_file_info(path: Path) -> FileInfo:
    """Get comprehensive file information."""
    try:
        stat_result = path.stat()
        size = stat_result.st_size
        return FileInfo(
            path=str(path),
            name=path.name,
            size_bytes=size,
            size_human=_format_size(size),
            modified_time=stat_result.st_mtime,
            modified_time_str=_format_time(stat_result.st_mtime),
            created_time=stat_result.st_ctime,
            created_time_str=_format_time(stat_result.st_ctime),
            is_file=path.is_file(),
            is_dir=path.is_dir(),
            extension=path.suffix.lower() if path.suffix else "",
            permissions=oct(stat.S_IMODE(stat_result.st_mode))[-3:],
        )
    except (OSError, PermissionError):
        return FileInfo(
            path=str(path),
            name=path.name,
            size_bytes=0,
            size_human="0 B",
            modified_time=0,
            modified_time_str="unknown",
            created_time=0,
            created_time_str="unknown",
            is_file=False,
            is_dir=False,
            extension="",
            permissions="---",
        )


# ============================================================================
# Tool: find_file
# ============================================================================

@ToolRegistry.register("find_file")
class FindFileTool(PolicyEnforcingTool):
    """Find files by name pattern across allowed directories."""

    tool_id = "find_file"

    def __init__(self, config=None):
        self._config = config

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="find_file",
            description=(
                "Find files by name or glob pattern. Searches recursively across "
                "allowed directories. Supports wildcards (*, ?) and character classes ([abc])."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Filename pattern to search for (e.g., '*.py', 'README*', 'config.json')",
                    },
                    "root": {
                        "type": "string",
                        "description": "Optional root directory to search (default: all allowed roots)",
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 50)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum directory depth to search (default: 10)",
                    },
                    "include_metadata": {
                        "type": "boolean",
                        "description": "Include file metadata in results (default: true)",
                    },
                },
                "required": ["pattern"],
            },
            category="filesystem",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        pattern = params.get("pattern", "")
        if not pattern:
            return ToolResult(
                tool_name="find_file",
                content="No pattern provided.",
                success=False,
            )

        root_str = params.get("root")
        max_results = params.get("max_results", 50)
        max_depth = params.get("max_depth")
        include_metadata = params.get("include_metadata", True)

        config = _config_for(self)
        roots = [_resolve_path(root_str)] if root_str else _get_allowed_roots(config)

        # Graph first: no filesystem walk when the index already knows the name.
        from .graph_bridge import entity_dict, find_entities, open_graph_store

        with open_graph_store() as graph:
            if graph is not None:
                matches = find_entities(
                    graph,
                    pattern,
                    entity_type="file",
                    root=str(roots[0]) if root_str else None,
                    limit=max_results,
                )
                if matches:
                    results = [entity_dict(graph, entity) for entity in matches]
                    lines = [
                        f"Found {len(results)} file(s) matching '{pattern}' (indexed):"
                    ]
                    for item in results:
                        lines.append(
                            f"  {item['path']} ({item['size_bytes']} bytes)"
                        )
                    return ToolResult(
                        tool_name="find_file",
                        content="\n".join(lines),
                        success=True,
                        metadata={
                            "pattern": pattern,
                            "count": len(results),
                            "results": results,
                            "source": "graph",
                            "truncated": len(results) >= max_results,
                            "warnings": (
                                [f"limited to {max_results} results"]
                                if len(results) >= max_results
                                else []
                            ),
                        },
                    )

        results = []
        for root in roots:
            if not root.exists():
                continue
            for file_path in _walk_filtered(root, config, max_depth):
                if _matches_pattern(file_path, pattern):
                    if include_metadata:
                        info = _get_file_info(file_path)
                        results.append({
                            "path": str(file_path),
                            "name": info.name,
                            "size": info.size_human,
                            "size_bytes": info.size_bytes,
                            "modified": info.modified_time_str,
                            "extension": info.extension,
                        })
                    else:
                        results.append(str(file_path))
                    if len(results) >= max_results:
                        break
            if len(results) >= max_results:
                break

        if not results:
            return ToolResult(
                tool_name="find_file",
                content=f"No files found matching pattern: {pattern}",
                success=True,
                metadata={"pattern": pattern, "count": 0, "results": []},
            )

        # Sort by modification time (newest first) if metadata included
        if include_metadata and results and isinstance(results[0], dict):
            results.sort(key=lambda x: x.get("modified", ""), reverse=True)

        output_lines = [f"Found {len(results)} file(s) matching '{pattern}':"]
        for r in results:
            if isinstance(r, dict):
                output_lines.append(f"  {r['path']} ({r['size']}, modified: {r['modified']})")
            else:
                output_lines.append(f"  {r}")

        return ToolResult(
            tool_name="find_file",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "pattern": pattern,
                "count": len(results),
                "results": results,
                "truncated": len(results) >= max_results,
            },
        )


# ============================================================================
# Tool: find_folder
# ============================================================================

@ToolRegistry.register("find_folder")
class FindFolderTool(PolicyEnforcingTool):
    """Find directories by name pattern across allowed directories."""

    tool_id = "find_folder"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="find_folder",
            description=(
                "Find directories/folders by name or glob pattern. Searches recursively "
                "across allowed directories. Useful for locating project folders, "
                "specific directory names, etc."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Directory name pattern to search for (e.g., '*project*', 'web3task', 'src')",
                    },
                    "root": {
                        "type": "string",
                        "description": "Optional root directory to search (default: all allowed roots)",
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 50)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum directory depth to search (default: 10)",
                    },
                },
                "required": ["pattern"],
            },
            category="filesystem",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        pattern = params.get("pattern", "")
        if not pattern:
            return ToolResult(
                tool_name="find_folder",
                content="No pattern provided.",
                success=False,
            )

        root_str = params.get("root")
        max_results = params.get("max_results", 50)
        max_depth = params.get("max_depth")
        timeout_seconds = params.get("timeout", 30.0)  # 30 second default timeout for folder search
        max_dirs = params.get("max_dirs", 5000)  # Limit total directories visited

        config = _config_for(self)
        # Use project scan dirs by default for folder search
        roots = [_resolve_path(root_str)] if root_str else _get_project_roots()

        from .graph_bridge import entity_dict, find_entities, open_graph_store

        with open_graph_store() as graph:
            if graph is not None:
                matches = find_entities(
                    graph,
                    pattern,
                    entity_type="directory",
                    root=str(roots[0]) if root_str else None,
                    limit=max_results,
                )
                if matches:
                    results = [entity_dict(graph, entity) for entity in matches]
                    lines = [
                        f"Found {len(results)} folder(s) matching '{pattern}' (indexed):"
                    ]
                    for item in results:
                        lines.append(f"  {item['path']}")
                    return ToolResult(
                        tool_name="find_folder",
                        content="\n".join(lines),
                        success=True,
                        metadata={
                            "pattern": pattern,
                            "count": len(results),
                            "results": results,
                            "source": "graph",
                            "truncated": len(results) >= max_results,
                            "warnings": (
                                [f"limited to {max_results} results"]
                                if len(results) >= max_results
                                else []
                            ),
                        },
                    )

        results = []
        total_dirs_visited = 0
        for root in roots:
            if not root.exists():
                continue
            # Walk and check directories with timeout
            import time
            start_time = time.time()
            timed_out = False
            
            def _walk_dirs(current: Path, depth: int):
                nonlocal timed_out, total_dirs_visited
                if timed_out or depth > (max_depth or config.max_search_depth):
                    return
                if total_dirs_visited >= max_dirs:
                    timed_out = True
                    return
                if (time.time() - start_time) > timeout_seconds:
                    timed_out = True
                    return
                try:
                    for entry in current.iterdir():
                        if timed_out:
                            return
                        if _is_excluded(entry, config.search_exclusions):
                            continue
                        if entry.is_dir():
                            total_dirs_visited += 1
                            if _matches_pattern(entry, pattern):
                                info = _get_file_info(entry)
                                results.append({
                                    "path": str(entry),
                                    "name": info.name,
                                    "modified": info.modified_time_str,
                                })
                                if len(results) >= max_results:
                                    return
                            # Only recurse if not at max depth
                            if depth < (max_depth or config.max_search_depth):
                                _walk_dirs(entry, depth + 1)
                                if len(results) >= max_results:
                                    return
                except (PermissionError, OSError):
                    pass
            _walk_dirs(root, 0)
            if len(results) >= max_results or timed_out:
                break

        if not results:
            return ToolResult(
                tool_name="find_folder",
                content=f"No directories found matching pattern: {pattern}",
                success=True,
                metadata={"pattern": pattern, "count": 0, "results": []},
            )

        # Sort by modification time (newest first)
        results.sort(key=lambda x: x.get("modified", ""), reverse=True)

        output_lines = [f"Found {len(results)} directory(ies) matching '{pattern}':"]
        for r in results:
            output_lines.append(f"  {r['path']} (modified: {r['modified']})")

        return ToolResult(
            tool_name="find_folder",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "pattern": pattern,
                "count": len(results),
                "results": results,
                "truncated": len(results) >= max_results,
            },
        )


# ============================================================================
# Tool: search_files (content search)
# ============================================================================

@ToolRegistry.register("search_files")
class SearchFilesTool(PolicyEnforcingTool):
    """Search file contents for text patterns (grep-like)."""

    tool_id = "search_files"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="search_files",
            description=(
                "Search file contents for a text pattern. Supports literal text and "
                "regular expressions. Searches across allowed directories with "
                "configurable file type filters."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Text or regex pattern to search for",
                    },
                    "root": {
                        "type": "string",
                        "description": "Optional root directory to search (default: all allowed roots)",
                    },
                    "file_pattern": {
                        "type": "string",
                        "description": "Optional file name pattern to filter (e.g., '*.py', '*.md')",
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum number of matches to return (default: 50)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum directory depth to search (default: 10)",
                    },
                    "case_sensitive": {
                        "type": "boolean",
                        "description": "Case-sensitive search (default: false)",
                    },
                    "use_regex": {
                        "type": "boolean",
                        "description": "Treat pattern as regular expression (default: false)",
                    },
                    "context_lines": {
                        "type": "integer",
                        "description": "Number of context lines around matches (default: 2)",
                    },
                },
                "required": ["pattern"],
            },
            category="filesystem",
            timeout_seconds=60.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        import re

        pattern = params.get("pattern", "")
        if not pattern:
            return ToolResult(
                tool_name="search_files",
                content="No search pattern provided.",
                success=False,
            )

        root_str = params.get("root")
        file_pattern = params.get("file_pattern")
        max_results = params.get("max_results", 50)
        max_depth = params.get("max_depth")
        case_sensitive = params.get("case_sensitive", False)
        use_regex = params.get("use_regex", False)
        context_lines = params.get("context_lines", 2)

        config = _config_for(self)
        roots = [_resolve_path(root_str)] if root_str else _get_allowed_roots(config)

        # Full-text search first when the graph has indexed content.
        if not use_regex:
            from .graph_bridge import open_graph_store, search_content

            extensions = None
            if file_pattern and file_pattern.startswith("*."):
                extensions = [file_pattern[1:]]
            with open_graph_store() as graph:
                if graph is not None:
                    hits = search_content(
                        graph,
                        pattern,
                        root=str(roots[0]) if root_str else None,
                        extensions=extensions,
                        limit=max_results,
                    )
                    if hits:
                        output = [
                            f"Found {len(hits)} indexed match(es) for '{pattern}':"
                        ]
                        for hit in hits:
                            snippet = (hit["snippet"] or "").replace("\n", " ")
                            output.append(f"  {hit['path']}: {snippet}")
                        return ToolResult(
                            tool_name="search_files",
                            content="\n".join(output),
                            success=True,
                            metadata={
                                "pattern": pattern,
                                "count": len(hits),
                                "results": hits,
                                "source": "graph",
                                "truncated": len(hits) >= max_results,
                                "warnings": (
                                    [f"limited to {max_results} results"]
                                    if len(hits) >= max_results
                                    else []
                                ),
                            },
                        )

        # Compile regex
        flags = 0 if case_sensitive else re.IGNORECASE
        if use_regex:
            try:
                regex = re.compile(pattern, flags)
            except re.error as e:
                return ToolResult(
                    tool_name="search_files",
                    content=f"Invalid regex pattern: {e}",
                    success=False,
                )
        else:
            # Escape for literal search
            regex = re.compile(re.escape(pattern), flags)

        results = []
        files_searched = 0

        for root in roots:
            if not root.exists():
                continue
            for file_path in _walk_filtered(root, config, max_depth):
                # Check file pattern filter
                if file_pattern and not _matches_pattern(file_path, file_pattern):
                    continue

                # Skip binary files and very large files
                try:
                    if file_path.stat().st_size > 10 * 1024 * 1024:  # 10MB limit
                        continue
                except OSError:
                    continue

                files_searched += 1
                try:
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                except (OSError, PermissionError):
                    continue

                lines = content.splitlines()
                for i, line in enumerate(lines):
                    matches = list(regex.finditer(line))
                    if matches:
                        # Get context lines
                        start = max(0, i - context_lines)
                        end = min(len(lines), i + context_lines + 1)
                        context = lines[start:end]

                        results.append({
                            "file": str(file_path),
                            "line_number": i + 1,
                            "line": line.strip(),
                            "context": [f"{start + j + 1}: {ctx.strip()}" for j, ctx in enumerate(context)],
                            "match_positions": [(m.start(), m.end()) for m in matches],
                        })
                        if len(results) >= max_results:
                            break
                if len(results) >= max_results:
                    break
            if len(results) >= max_results:
                break

        if not results:
            return ToolResult(
                tool_name="search_files",
                content=f"No matches found for pattern: {pattern}",
                success=True,
                metadata={
                    "pattern": pattern,
                    "files_searched": files_searched,
                    "count": 0,
                    "results": [],
                },
            )

        output_lines = [f"Found {len(results)} match(es) for '{pattern}' in {files_searched} file(s):"]
        for r in results:
            output_lines.append(f"\n  {r['file']}:{r['line_number']}")
            output_lines.append(f"    {r['line']}")
            if context_lines > 0:
                for ctx in r['context']:
                    marker = ">>>" if str(r['line_number']) in ctx else "   "
                    output_lines.append(f"    {marker} {ctx}")

        return ToolResult(
            tool_name="search_files",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "pattern": pattern,
                "files_searched": files_searched,
                "count": len(results),
                "results": results,
                "truncated": len(results) >= max_results,
            },
        )


# ============================================================================
# Tool: list_directory
# ============================================================================

@ToolRegistry.register("list_directory")
class ListDirectoryTool(PolicyEnforcingTool):
    """List directory contents with metadata."""

    tool_id = "list_directory"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="list_directory",
            description=(
                "List contents of a directory with file metadata (size, dates, type). "
                "Supports sorting and filtering options."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory path to list",
                    },
                    "recursive": {
                        "type": "boolean",
                        "description": "List recursively (default: false)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum depth for recursive listing (default: 3)",
                    },
                    "sort_by": {
                        "type": "string",
                        "description": "Sort field: name, size, modified, created, type (default: name)",
                    },
                    "sort_order": {
                        "type": "string",
                        "description": "Sort order: asc or desc (default: asc)",
                    },
                    "filter": {
                        "type": "string",
                        "description": "File pattern filter (e.g., '*.py')",
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "description": "Include hidden files (default: false)",
                    },
                },
                "required": ["path"],
            },
            category="filesystem",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="list_directory",
                content="No path provided.",
                success=False,
            )

        recursive = params.get("recursive", False)
        max_depth = params.get("max_depth", 3)
        sort_by = params.get("sort_by", "name")
        sort_order = params.get("sort_order", "asc")
        filter_pattern = params.get("filter")
        include_hidden = params.get("include_hidden", False)

        config = _config_for(self)
        path = _resolve_path(path_str)

        if not path.exists():
            return ToolResult(
                tool_name="list_directory",
                content=f"Path not found: {path_str}",
                success=False,
            )
        if not path.is_dir():
            return ToolResult(
                tool_name="list_directory",
                content=f"Not a directory: {path_str}",
                success=False,
            )

        results = []

        # Prefer the knowledge graph when this directory has been indexed.
        from .graph_bridge import (
            directory_children,
            directory_tree,
            entity_dict,
            open_graph_store,
        )

        with open_graph_store() as graph:
            if graph is not None:
                entities = (
                    directory_tree(graph, str(path), max_depth=max_depth, limit=1000)
                    if recursive
                    else directory_children(graph, str(path), limit=1000)
                )
                for entity in entities:
                    item = entity_dict(graph, entity)
                    if not include_hidden and item["name"].startswith("."):
                        continue
                    if filter_pattern and not _matches_pattern(
                        Path(item["path"]), filter_pattern
                    ):
                        continue
                    results.append(
                        {
                            "path": item["path"],
                            "name": item["name"],
                            "size": _format_size(item["size_bytes"] or 0),
                            "size_bytes": item["size_bytes"] or 0,
                            "modified": _format_time(item["modified_at"] or 0),
                            "created": "",
                            "type": "directory"
                            if entity.entity_type == "directory"
                            else "file",
                            "extension": Path(item["name"]).suffix.lower(),
                            "depth": max(
                                0,
                                len(
                                    Path(item["path"])
                                    .relative_to(path)
                                    .parts
                                )
                                - 1,
                            )
                            if Path(item["path"]) != path
                            else 0,
                        }
                    )

        if results:
            return self._format_listing(
                path, results, sort_by, sort_order, source="graph"
            )

        def _collect(current: Path, depth: int):
            if depth > max_depth:
                return
            try:
                for entry in current.iterdir():
                    if not include_hidden and entry.name.startswith('.'):
                        continue
                    if _is_excluded(entry, config.search_exclusions):
                        continue
                    if filter_pattern and not _matches_pattern(entry, filter_pattern):
                        if entry.is_dir() and recursive:
                            _collect(entry, depth + 1)
                        continue
                    info = _get_file_info(entry)
                    results.append({
                        "path": str(entry),
                        "name": info.name,
                        "size": info.size_human,
                        "size_bytes": info.size_bytes,
                        "modified": info.modified_time_str,
                        "created": info.created_time_str,
                        "type": "directory" if info.is_dir else "file",
                        "extension": info.extension,
                        "depth": depth,
                    })
                    if entry.is_dir() and recursive:
                        _collect(entry, depth + 1)
            except (PermissionError, OSError):
                pass

        _collect(path, 0)

        return self._format_listing(path, results, sort_by, sort_order)

    def _format_listing(
        self,
        path: Path,
        results: List[dict],
        sort_by: str,
        sort_order: str,
        *,
        source: str = "filesystem",
    ) -> ToolResult:
        # Sort results
        reverse = sort_order.lower() == "desc"
        if sort_by == "size":
            results.sort(key=lambda x: x["size_bytes"], reverse=reverse)
        elif sort_by == "modified":
            results.sort(key=lambda x: x["modified"], reverse=reverse)
        elif sort_by == "created":
            results.sort(key=lambda x: x["created"], reverse=reverse)
        elif sort_by == "type":
            results.sort(key=lambda x: x["type"], reverse=reverse)
        else:  # name
            results.sort(key=lambda x: x["name"].lower(), reverse=reverse)

        # Format output
        files = [r for r in results if r["type"] == "file"]
        dirs = [r for r in results if r["type"] == "directory"]

        output_lines = [f"Directory: {path} ({len(dirs)} dirs, {len(files)} files)"]
        
        for d in dirs:
            indent = "  " * d["depth"]
            output_lines.append(f"{indent}📁 {d['name']}/ (modified: {d['modified']})")
        for f in files:
            indent = "  " * f["depth"]
            output_lines.append(f"{indent}📄 {f['name']} ({f['size']}, modified: {f['modified']})")

        return ToolResult(
            tool_name="list_directory",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "path": str(path),
                "total_dirs": len(dirs),
                "total_files": len(files),
                "results": results,
                "source": source,
                "truncated": len(results) >= 1000,
                "warnings": (
                    ["listing limited to 1000 entries"]
                    if len(results) >= 1000
                    else []
                ),
            },
        )


# ============================================================================
# Tool: get_file_metadata
# ============================================================================

@ToolRegistry.register("get_file_metadata")
class GetFileMetadataTool(PolicyEnforcingTool):
    """Get detailed metadata for a specific file or directory."""

    tool_id = "get_file_metadata"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_file_metadata",
            description=(
                "Get detailed metadata for a file or directory including size, "
                "timestamps, permissions, type, and hash."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the file or directory",
                    },
                    "compute_hash": {
                        "type": "boolean",
                        "description": "Compute SHA256 hash (for files only, default: false)",
                    },
                },
                "required": ["path"],
            },
            category="filesystem",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="get_file_metadata",
                content="No path provided.",
                success=False,
            )

        compute_hash = params.get("compute_hash", False)
        path = _resolve_path(path_str)

        if not path.exists():
            return ToolResult(
                tool_name="get_file_metadata",
                content=f"Path not found: {path_str}",
                success=False,
            )

        info = _get_file_info(path)
        stat_result = path.stat()

        # Compute hash if requested
        file_hash = None
        if compute_hash and info.is_file:
            try:
                hasher = hashlib.sha256()
                with open(path, 'rb') as f:
                    for chunk in iter(lambda: f.read(8192), b''):
                        hasher.update(chunk)
                file_hash = hasher.hexdigest()
            except (OSError, PermissionError):
                file_hash = "error"

        # Get MIME type for files
        mime_type = None
        if info.is_file:
            import mimetypes
            mime_type, _ = mimetypes.guess_type(str(path))

        output = {
            "path": str(path),
            "name": info.name,
            "type": "directory" if info.is_dir else "file",
            "size_bytes": info.size_bytes,
            "size_human": info.size_human,
            "extension": info.extension,
            "mime_type": mime_type,
            "modified_time": info.modified_time_str,
            "modified_timestamp": info.modified_time,
            "created_time": info.created_time_str,
            "created_timestamp": info.created_time,
            "accessed_time": _format_time(stat_result.st_atime),
            "accessed_timestamp": stat_result.st_atime,
            "permissions": info.permissions,
            "mode": oct(stat.S_IMODE(stat_result.st_mode)),
            "inode": stat_result.st_ino,
            "device": stat_result.st_dev,
            "links": stat_result.st_nlink,
            "sha256": file_hash,
        }

        output_lines = [f"Metadata for: {path}"]
        for key, value in output.items():
            if key not in ("path", "name"):
                output_lines.append(f"  {key}: {value}")

        return ToolResult(
            tool_name="get_file_metadata",
            content="\n".join(output_lines),
            success=True,
            metadata=output,
        )


# ============================================================================
# Tool: get_recent_files
# ============================================================================

@ToolRegistry.register("get_recent_files")
class GetRecentFilesTool(PolicyEnforcingTool):
    """Get recently modified files across allowed directories."""

    tool_id = "get_recent_files"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_recent_files",
            description=(
                "Find the most recently modified files across allowed directories. "
                "Useful for finding what you've been working on recently."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "root": {
                        "type": "string",
                        "description": "Optional root directory (default: all allowed roots)",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Number of recent files to return (default: 20)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum directory depth to search (default: 10)",
                    },
                    "hours": {
                        "type": "integer",
                        "description": "Only files modified within this many hours (default: no limit)",
                    },
                    "file_pattern": {
                        "type": "string",
                        "description": "Optional file pattern filter (e.g., '*.py', '*.pdf')",
                    },
                },
                "required": [],
            },
            category="filesystem",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        root_str = params.get("root")
        limit = params.get("limit", 20)
        max_depth = params.get("max_depth")
        hours = params.get("hours")
        file_pattern = params.get("file_pattern")

        config = _config_for(self)
        roots = [_resolve_path(root_str)] if root_str else _get_allowed_roots(config)

        # Prefer the knowledge graph when it has indexed files.
        from .graph_bridge import entity_dict, open_graph_store, recent_files

        with open_graph_store() as graph:
            if graph is not None:
                entities = recent_files(
                    graph, root=str(roots[0]) if root_str else None, limit=limit
                )
                graph_results = []
                for entity in entities:
                    item = entity_dict(graph, entity)
                    if file_pattern and not _matches_pattern(
                        Path(item["path"]), file_pattern
                    ):
                        continue
                    if hours and (item["modified_at"] or 0) < time.time() - hours * 3600:
                        continue
                    graph_results.append(
                        {
                            "path": item["path"],
                            "name": item["name"],
                            "size": _format_size(item["size_bytes"] or 0),
                            "size_bytes": item["size_bytes"] or 0,
                            "modified": _format_time(item["modified_at"] or 0),
                            "modified_timestamp": item["modified_at"] or 0,
                            "extension": Path(item["name"]).suffix.lower(),
                        }
                    )
                if graph_results:
                    output_lines = [
                        f"Most recent {len(graph_results)} file(s) (indexed):"
                    ]
                    for item in graph_results:
                        output_lines.append(
                            f"  {item['path']} ({item['size']}, "
                            f"modified: {item['modified']})"
                        )
                    return ToolResult(
                        tool_name="get_recent_files",
                        content="\n".join(output_lines),
                        success=True,
                        metadata={
                            "count": len(graph_results),
                            "results": graph_results,
                            "source": "graph",
                            "truncated": len(graph_results) >= limit,
                            "warnings": (
                                [f"limited to {limit} results"]
                                if len(graph_results) >= limit
                                else []
                            ),
                        },
                    )

        cutoff_time = time.time() - (hours * 3600) if hours else 0

        all_files = []
        for root in roots:
            if not root.exists():
                continue
            for file_path in _walk_filtered(root, config, max_depth):
                if file_pattern and not _matches_pattern(file_path, file_pattern):
                    continue
                try:
                    mtime = file_path.stat().st_mtime
                    if cutoff_time and mtime < cutoff_time:
                        continue
                    info = _get_file_info(file_path)
                    all_files.append({
                        "path": str(file_path),
                        "name": info.name,
                        "size": info.size_human,
                        "size_bytes": info.size_bytes,
                        "modified": info.modified_time_str,
                        "modified_timestamp": mtime,
                        "extension": info.extension,
                    })
                except (OSError, PermissionError):
                    pass

        # Sort by modification time (newest first)
        all_files.sort(key=lambda x: x["modified_timestamp"], reverse=True)
        results = all_files[:limit]

        if not results:
            return ToolResult(
                tool_name="get_recent_files",
                content="No recent files found.",
                success=True,
                metadata={"count": 0, "results": []},
            )

        output_lines = [f"Most recent {len(results)} file(s):"]
        for r in results:
            output_lines.append(f"  {r['path']} ({r['size']}, modified: {r['modified']})")

        return ToolResult(
            tool_name="get_recent_files",
            content="\n".join(output_lines),
            success=True,
            metadata={"count": len(results), "results": results},
        )


# ============================================================================
# Tool: find_large_files
# ============================================================================

@ToolRegistry.register("find_large_files")
class FindLargeFilesTool(PolicyEnforcingTool):
    """Find files exceeding a size threshold."""

    tool_id = "find_large_files"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="find_large_files",
            description=(
                "Find large files consuming disk space. Helps identify files to "
                "clean up or archive. Searches across allowed directories."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "root": {
                        "type": "string",
                        "description": "Optional root directory (default: all allowed roots)",
                    },
                    "min_size_mb": {
                        "type": "number",
                        "description": "Minimum file size in MB (default: 100)",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum results to return (default: 20)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum directory depth (default: 10)",
                    },
                },
                "required": [],
            },
            category="filesystem",
            timeout_seconds=60.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        root_str = params.get("root")
        min_size_mb = params.get("min_size_mb", 100)
        limit = params.get("limit", 20)
        max_depth = params.get("max_depth")

        min_size_bytes = int(min_size_mb * 1024 * 1024)

        config = _config_for(self)
        roots = [_resolve_path(root_str)] if root_str else _get_allowed_roots(config)

        from .graph_bridge import entity_dict, large_files, open_graph_store

        with open_graph_store() as graph:
            if graph is not None:
                entities = large_files(
                    graph,
                    root=str(roots[0]) if root_str else None,
                    limit=limit,
                    min_size=min_size_bytes,
                )
                if entities:
                    graph_results = [
                        {
                            "path": item["path"],
                            "name": item["name"],
                            "size": _format_size(item["size_bytes"] or 0),
                            "size_bytes": item["size_bytes"] or 0,
                            "modified": _format_time(item["modified_at"] or 0),
                            "extension": Path(item["name"]).suffix.lower(),
                        }
                        for item in (entity_dict(graph, entity) for entity in entities)
                    ]
                    output_lines = [
                        f"Found {len(graph_results)} file(s) larger than "
                        f"{min_size_mb} MB (indexed):"
                    ]
                    for item in graph_results:
                        output_lines.append(
                            f"  {item['path']} ({item['size']}, "
                            f"modified: {item['modified']})"
                        )
                    return ToolResult(
                        tool_name="find_large_files",
                        content="\n".join(output_lines),
                        success=True,
                        metadata={
                            "min_size_mb": min_size_mb,
                            "count": len(graph_results),
                            "results": graph_results,
                            "source": "graph",
                            "truncated": len(graph_results) >= limit,
                            "warnings": (
                                [f"limited to {limit} results"]
                                if len(graph_results) >= limit
                                else []
                            ),
                        },
                    )

        all_files = []
        for root in roots:
            if not root.exists():
                continue
            for file_path in _walk_filtered(root, config, max_depth):
                try:
                    size = file_path.stat().st_size
                    if size >= min_size_bytes:
                        info = _get_file_info(file_path)
                        all_files.append({
                            "path": str(file_path),
                            "name": info.name,
                            "size": info.size_human,
                            "size_bytes": size,
                            "modified": info.modified_time_str,
                            "extension": info.extension,
                        })
                except (OSError, PermissionError):
                    pass

        all_files.sort(key=lambda x: x["size_bytes"], reverse=True)
        results = all_files[:limit]

        if not results:
            return ToolResult(
                tool_name="find_large_files",
                content=f"No files larger than {min_size_mb} MB found.",
                success=True,
                metadata={"min_size_mb": min_size_mb, "count": 0, "results": []},
            )

        output_lines = [f"Found {len(results)} file(s) larger than {min_size_mb} MB:"]
        for r in results:
            output_lines.append(f"  {r['path']} ({r['size']}, modified: {r['modified']})")

        return ToolResult(
            tool_name="find_large_files",
            content="\n".join(output_lines),
            success=True,
            metadata={"min_size_mb": min_size_mb, "count": len(results), "results": results},
        )


# ============================================================================
# Tool: find_duplicate_files
# ============================================================================

@ToolRegistry.register("find_duplicate_files")
class FindDuplicateFilesTool(PolicyEnforcingTool):
    """Find duplicate files by content hash."""

    tool_id = "find_duplicate_files"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="find_duplicate_files",
            description=(
                "Find duplicate files by comparing content hashes (SHA256). "
                "Useful for identifying redundant files wasting disk space."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "root": {
                        "type": "string",
                        "description": "Optional root directory (default: all allowed roots)",
                    },
                    "min_size_mb": {
                        "type": "number",
                        "description": "Minimum file size to consider (default: 1 MB)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum directory depth (default: 10)",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum duplicate groups to return (default: 20)",
                    },
                },
                "required": [],
            },
            category="filesystem",
            timeout_seconds=120.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        root_str = params.get("root")
        min_size_mb = params.get("min_size_mb", 1)
        max_depth = params.get("max_depth")
        limit = params.get("limit", 20)

        min_size_bytes = int(min_size_mb * 1024 * 1024)

        config = _config_for(self)
        roots = [_resolve_path(root_str)] if root_str else _get_allowed_roots(config)

        from .graph_bridge import open_graph_store

        with open_graph_store() as graph:
            if graph is not None:
                groups = graph.duplicate_file_groups(limit=max(limit * 4, limit))
                filtered: List[dict] = []
                for group in groups:
                    members = [
                        member
                        for member in group["files"]
                        if (member.get("size_bytes") or 0) >= min_size_bytes
                        and any(
                            is_within(member["canonical_path"], root)
                            for root in roots
                        )
                    ]
                    if len(members) >= 2:
                        filtered.append(
                            {
                                **group,
                                "count": len(members),
                                "total_bytes": sum(
                                    member.get("size_bytes") or 0
                                    for member in members
                                ),
                                "files": members,
                            }
                        )
                filtered = filtered[:limit]
                if filtered:
                    output_lines = [
                        f"Found {len(filtered)} duplicate group(s) (indexed):"
                    ]
                    for group in filtered:
                        size_mb = group["total_bytes"] / (1024 * 1024)
                        output_lines.append(
                            f"\n  Group (hash: {group['content_hash'][:16]}..., "
                            f"size: {size_mb:.1f} MB):"
                        )
                        for member in group["files"]:
                            output_lines.append(f"    {member['canonical_path']}")
                    return ToolResult(
                        tool_name="find_duplicate_files",
                        content="\n".join(output_lines),
                        success=True,
                        metadata={
                            "count": len(filtered),
                            "groups": filtered,
                            "source": "graph",
                            "truncated": len(filtered) >= limit,
                            "warnings": (
                                [f"limited to {limit} groups"]
                                if len(filtered) >= limit
                                else []
                            ),
                        },
                    )

        # First pass: collect files by size
        size_map: Dict[int, List[Path]] = {}
        for root in roots:
            if not root.exists():
                continue
            for file_path in _walk_filtered(root, config, max_depth):
                try:
                    size = file_path.stat().st_size
                    if size >= min_size_bytes:
                        size_map.setdefault(size, []).append(file_path)
                except (OSError, PermissionError):
                    pass

        # Second pass: hash files with same size
        hash_map: Dict[str, List[Path]] = {}
        for size, files in size_map.items():
            if len(files) < 2:
                continue
            for file_path in files:
                try:
                    hasher = hashlib.sha256()
                    with open(file_path, 'rb') as f:
                        for chunk in iter(lambda: f.read(8192), b''):
                            hasher.update(chunk)
                    file_hash = hasher.hexdigest()
                    hash_map.setdefault(file_hash, []).append(file_path)
                except (OSError, PermissionError):
                    pass

        # Find duplicates (hashes with multiple files)
        duplicate_groups = [
            {"hash": h, "files": [str(f) for f in files], "size": files[0].stat().st_size}
            for h, files in hash_map.items()
            if len(files) > 1
        ]

        duplicate_groups.sort(key=lambda x: x["size"], reverse=True)
        results = duplicate_groups[:limit]

        if not results:
            return ToolResult(
                tool_name="find_duplicate_files",
                content="No duplicate files found.",
                success=True,
                metadata={"count": 0, "groups": []},
            )

        output_lines = [f"Found {len(results)} duplicate group(s):"]
        for group in results:
            size_mb = group["size"] / (1024 * 1024)
            output_lines.append(f"\n  Group (hash: {group['hash'][:16]}..., size: {size_mb:.1f} MB):")
            for f in group["files"]:
                output_lines.append(f"    {f}")

        return ToolResult(
            tool_name="find_duplicate_files",
            content="\n".join(output_lines),
            success=True,
            metadata={"count": len(results), "groups": results},
        )


# ============================================================================
# Tool: get_directory_tree
# ============================================================================

@ToolRegistry.register("get_directory_tree")
class GetDirectoryTreeTool(PolicyEnforcingTool):
    """Get a tree representation of a directory structure."""

    tool_id = "get_directory_tree"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_directory_tree",
            description=(
                "Generate a tree visualization of a directory structure. "
                "Shows nested directories and files with optional metadata."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Root directory path",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum depth to display (default: 3)",
                    },
                    "show_files": {
                        "type": "boolean",
                        "description": "Show files in tree (default: true)",
                    },
                    "show_size": {
                        "type": "boolean",
                        "description": "Show file sizes (default: false)",
                    },
                    "filter": {
                        "type": "string",
                        "description": "Pattern to filter entries (e.g., '*.py')",
                    },
                },
                "required": ["path"],
            },
            category="filesystem",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="get_directory_tree",
                content="No path provided.",
                success=False,
            )

        max_depth = params.get("max_depth", 3)
        show_files = params.get("show_files", True)
        show_size = params.get("show_size", False)
        filter_pattern = params.get("filter")

        config = _config_for(self)
        path = _resolve_path(path_str)

        if not path.exists():
            return ToolResult(
                tool_name="get_directory_tree",
                content=f"Path not found: {path_str}",
                success=False,
            )
        if not path.is_dir():
            return ToolResult(
                tool_name="get_directory_tree",
                content=f"Not a directory: {path_str}",
                success=False,
            )

        lines = [f"{path.name}/"]

        from .graph_bridge import directory_tree_nodes, open_graph_store

        with open_graph_store() as graph:
            if graph is not None:
                nodes = directory_tree_nodes(
                    graph, str(path), max_depth=max_depth, limit=1000
                )
                if nodes:
                    for entity, depth in nodes:
                        if entity.name.startswith(".") and not filter_pattern:
                            continue
                        if filter_pattern and not _matches_pattern(
                            Path(entity.name), filter_pattern
                        ):
                            continue
                        indent = "    " * (depth - 1)
                        if entity.entity_type == "directory":
                            lines.append(f"{indent}{entity.name}/")
                        elif show_files:
                            size = ""
                            if show_size:
                                metadata = graph.get_file_metadata(
                                    entity.entity_id
                                )
                                if metadata is not None:
                                    size = f" ({_format_size(metadata.size_bytes)})"
                            lines.append(f"{indent}{entity.name}{size}")
                    return ToolResult(
                        tool_name="get_directory_tree",
                        content="\n".join(lines),
                        success=True,
                        metadata={
                            "path": str(path),
                            "max_depth": max_depth,
                            "source": "graph",
                            "truncated": len(nodes) >= 1000,
                            "warnings": (
                                ["tree limited to 1000 entries"]
                                if len(nodes) >= 1000
                                else []
                            ),
                        },
                    )

        def _build_tree(current: Path, prefix: str, depth: int):
            if depth >= max_depth:
                return
            try:
                entries = sorted(current.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
            except (PermissionError, OSError):
                return

            filtered = []
            for e in entries:
                if _is_excluded(e, config.search_exclusions):
                    continue
                if e.name.startswith('.') and not filter_pattern:
                    continue
                if filter_pattern and not _matches_pattern(e, filter_pattern):
                    if e.is_dir():
                        _build_tree(e, prefix, depth + 1)
                    continue
                filtered.append(e)

            for i, entry in enumerate(filtered):
                is_last = i == len(filtered) - 1
                connector = "â””â”€â”€ " if is_last else "â”œâ”€â”€ "
                new_prefix = prefix + ("    " if is_last else "â”‚   ")

                if entry.is_dir():
                    lines.append(f"{prefix}{connector}{entry.name}/")
                    _build_tree(entry, new_prefix, depth + 1)
                elif show_files:
                    info = ""
                    if show_size and entry.is_file():
                        try:
                            size = entry.stat().st_size
                            info = f" ({_format_size(size)})"
                        except OSError:
                            pass
                    lines.append(f"{prefix}{connector}{entry.name}{info}")

        _build_tree(path, "", 0)

        return ToolResult(
            tool_name="get_directory_tree",
            content="\n".join(lines),
            success=True,
            metadata={"path": str(path), "max_depth": max_depth},
        )


__all__ = [
    "FindFileTool",
    "FindFolderTool",
    "SearchFilesTool",
    "ListDirectoryTool",
    "GetFileMetadataTool",
    "GetRecentFilesTool",
    "FindLargeFilesTool",
    "FindDuplicateFilesTool",
    "GetDirectoryTreeTool",
]