"""PC Intelligence document parsing and analysis tools."""

from __future__ import annotations

import csv
import json
import mimetypes
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.pc_intelligence.config import DocumentParsingConfig, load_pc_intelligence_config
from openjarvis.pc_intelligence.security.tool_guard import PolicyEnforcingTool
from openjarvis.tools._stubs import ToolSpec


_DEFAULT_CONFIG = load_pc_intelligence_config()


def _get_doc_config() -> DocumentParsingConfig:
    try:
        from openjarvis.core.config import load_config
        main_config = load_config()
        if hasattr(main_config, 'pc_intelligence') and main_config.pc_intelligence:
            return main_config.pc_intelligence.document
    except Exception:
        pass
    return _DEFAULT_CONFIG


def _resolve_path(path: str) -> Path:
    return Path(path).expanduser().resolve()


def _sanitize_untrusted(text: str, source: str) -> tuple[str, dict]:
    """Redact secrets, scan for injection, and delimit untrusted content."""
    from openjarvis.pc_intelligence.security.injection import scan_untrusted
    from openjarvis.pc_intelligence.security.redaction import Redactor

    redacted = Redactor().redact(text or "")
    scanned = scan_untrusted(redacted.text, source=source)
    info = {
        "redacted": len(redacted.findings),
        "injection_findings": len(scanned.findings),
        "injection_threat": (
            scanned.threat_level.value if scanned.threat_level else None
        ),
        "clean": scanned.is_clean,
    }
    return scanned.envelope(), info


def _format_size(size_bytes: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"


# ============================================================================
# Document Parsers
# ============================================================================

def _parse_pdf(file_path: Path) -> Dict[str, Any]:
    """Parse PDF file."""
    try:
        import pypdf
        reader = pypdf.PdfReader(str(file_path))
        text_parts = []
        for page in reader.pages:
            text_parts.append(page.extract_text() or "")
        full_text = "\n".join(text_parts)
        
        meta = reader.metadata or {}
        return {
            "text": full_text,
            "pages": len(reader.pages),
            "metadata": {
                "title": meta.get("/Title", ""),
                "author": meta.get("/Author", ""),
                "subject": meta.get("/Subject", ""),
                "creator": meta.get("/Creator", ""),
                "producer": meta.get("/Producer", ""),
                "creation_date": str(meta.get("/CreationDate", "")),
                "modification_date": str(meta.get("/ModDate", "")),
            },
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_docx(file_path: Path) -> Dict[str, Any]:
    """Parse DOCX file."""
    try:
        from docx import Document
        doc = Document(str(file_path))
        text_parts = []
        for para in doc.paragraphs:
            text_parts.append(para.text)
        # Also extract tables
        for table in doc.tables:
            for row in table.rows:
                text_parts.append(" | ".join(cell.text for cell in row.cells))
        full_text = "\n".join(text_parts)
        
        core_props = doc.core_properties
        return {
            "text": full_text,
            "paragraphs": len(doc.paragraphs),
            "tables": len(doc.tables),
            "metadata": {
                "title": core_props.title or "",
                "author": core_props.author or "",
                "subject": core_props.subject or "",
                "keywords": core_props.keywords or "",
                "created": str(core_props.created) if core_props.created else "",
                "modified": str(core_props.modified) if core_props.modified else "",
            },
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_text(file_path: Path) -> Dict[str, Any]:
    """Parse plain text, Markdown, code files."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        return {
            "text": text,
            "lines": len(lines),
            "chars": len(text),
            "metadata": {},
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_csv(file_path: Path) -> Dict[str, Any]:
    """Parse CSV file."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        reader = csv.reader(text.splitlines())
        rows = list(reader)
        headers = rows[0] if rows else []
        data_rows = rows[1:] if len(rows) > 1 else []
        return {
            "text": text,
            "rows": len(data_rows),
            "columns": len(headers),
            "headers": headers,
            "sample_data": data_rows[:5],
            "metadata": {},
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_json(file_path: Path) -> Dict[str, Any]:
    """Parse JSON file."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(text)
        return {
            "text": text,
            "json": data,
            "metadata": {"keys": list(data.keys()) if isinstance(data, dict) else []},
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_yaml(file_path: Path) -> Dict[str, Any]:
    """Parse YAML file."""
    try:
        import yaml
        text = file_path.read_text(encoding="utf-8", errors="replace")
        data = yaml.safe_load(text)
        return {
            "text": text,
            "yaml": data,
            "metadata": {"keys": list(data.keys()) if isinstance(data, dict) else []},
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_xml(file_path: Path) -> Dict[str, Any]:
    """Parse XML file."""
    try:
        tree = ET.parse(str(file_path))
        root = tree.getroot()
        text = ET.tostring(root, encoding="unicode")
        return {
            "text": text,
            "xml_root": root.tag,
            "xml_children": len(list(root)),
            "metadata": {"attributes": root.attrib},
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_excel(file_path: Path) -> Dict[str, Any]:
    """Parse Excel file."""
    try:
        import openpyxl
        wb = openpyxl.load_workbook(str(file_path), read_only=True)
        sheets = {}
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            rows = []
            for i, row in enumerate(ws.iter_rows(values_only=True)):
                if i == 0:
                    headers = [str(c) if c is not None else "" for c in row]
                else:
                    rows.append([str(c) if c is not None else "" for c in row])
            sheets[sheet_name] = {
                "headers": headers,
                "rows": rows[:10],  # Sample
                "row_count": len(rows),
            }
        wb.close()
        return {
            "text": f"Excel file with {len(sheets)} sheets",
            "sheets": sheets,
            "metadata": {"sheet_names": list(sheets.keys())},
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _parse_source_code(file_path: Path, language: str) -> Dict[str, Any]:
    """Parse source code file for structure."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        
        # Language-specific parsing
        functions = []
        classes = []
        imports = []
        
        if language == "python":
            import ast
            try:
                tree = ast.parse(text)
                for node in ast.walk(tree):
                    if isinstance(node, ast.FunctionDef):
                        functions.append(node.name)
                    elif isinstance(node, ast.ClassDef):
                        classes.append(node.name)
                    elif isinstance(node, (ast.Import, ast.ImportFrom)):
                        for alias in node.names:
                            imports.append(alias.name)
            except Exception:
                pass
        elif language in ("javascript", "typescript"):
            # Simple regex-based extraction
            functions = re.findall(r"(?:function\s+(\w+)|const\s+(\w+)\s*=\s*(?:async\s*)?\(|=>\s*{)", text)
            functions = [f[0] or f[1] for f in functions if f[0] or f[1]]
            classes = re.findall(r"class\s+(\w+)", text)
            imports = re.findall(r"import\s+(?:{[^}]+}|[\w*]+)\s+from\s+['\"]([^'\"]+)['\"]", text)
        
        return {
            "text": text,
            "lines": len(lines),
            "functions": functions[:50],
            "classes": classes[:50],
            "imports": imports[:50],
            "metadata": {"language": language},
        }
    except Exception as e:
        return {"error": str(e), "text": ""}


def _detect_language(file_path: Path) -> str:
    """Detect programming language from file extension."""
    ext = file_path.suffix.lower()
    lang_map = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".java": "java",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".cxx": "cpp",
        ".c": "c",
        ".h": "c",
        ".hpp": "cpp",
        ".cs": "csharp",
        ".go": "go",
        ".rs": "rust",
        ".rb": "ruby",
        ".php": "php",
        ".swift": "swift",
        ".kt": "kotlin",
        ".scala": "scala",
        ".sql": "sql",
        ".html": "html",
        ".htm": "html",
        ".css": "css",
        ".scss": "scss",
        ".sass": "sass",
        ".sh": "bash",
        ".bat": "batch",
        ".ps1": "powershell",
    }
    return lang_map.get(ext, "text")


# Parser registry
PARSERS = {
    ".pdf": _parse_pdf,
    ".docx": _parse_docx,
    ".txt": _parse_text,
    ".md": _parse_text,
    ".markdown": _parse_text,
    ".rst": _parse_text,
    ".csv": _parse_csv,
    ".json": _parse_json,
    ".yaml": _parse_yaml,
    ".yml": _parse_yaml,
    ".xml": _parse_xml,
    ".xlsx": _parse_excel,
    ".xls": _parse_excel,
    ".log": _parse_text,
    ".py": lambda p: _parse_source_code(p, "python"),
    ".js": lambda p: _parse_source_code(p, "javascript"),
    ".jsx": lambda p: _parse_source_code(p, "javascript"),
    ".ts": lambda p: _parse_source_code(p, "typescript"),
    ".tsx": lambda p: _parse_source_code(p, "typescript"),
    ".java": lambda p: _parse_source_code(p, "java"),
    ".cpp": lambda p: _parse_source_code(p, "cpp"),
    ".c": lambda p: _parse_source_code(p, "c"),
    ".h": lambda p: _parse_source_code(p, "c"),
    ".hpp": lambda p: _parse_source_code(p, "cpp"),
    ".cs": lambda p: _parse_source_code(p, "csharp"),
    ".go": lambda p: _parse_source_code(p, "go"),
    ".rs": lambda p: _parse_source_code(p, "rust"),
    ".rb": lambda p: _parse_source_code(p, "ruby"),
    ".php": lambda p: _parse_source_code(p, "php"),
    ".swift": lambda p: _parse_source_code(p, "swift"),
    ".kt": lambda p: _parse_source_code(p, "kotlin"),
    ".sql": lambda p: _parse_source_code(p, "sql"),
    ".html": lambda p: _parse_source_code(p, "html"),
    ".css": lambda p: _parse_source_code(p, "css"),
    ".sh": lambda p: _parse_source_code(p, "bash"),
    ".bat": lambda p: _parse_source_code(p, "batch"),
    ".ps1": lambda p: _parse_source_code(p, "powershell"),
    ".dockerfile": _parse_text,
    ".env": _parse_text,
    ".config": _parse_text,
    ".ini": _parse_text,
    ".cfg": _parse_text,
    ".toml": _parse_yaml,  # TOML is similar to YAML
}


def _parse_document(file_path: Path) -> Dict[str, Any]:
    """Parse a document using the appropriate parser."""
    ext = file_path.suffix.lower()
    parser = PARSERS.get(ext, _parse_text)
    result = parser(file_path)
    result["extension"] = ext
    result["file_path"] = str(file_path)
    return result


def _chunk_text(text: str, chunk_size: int = 1000, overlap: int = 200) -> List[str]:
    """Split text into overlapping chunks."""
    if len(text) <= chunk_size:
        return [text]
    
    chunks = []
    start = 0
    while start < len(text):
        end = min(start + chunk_size, len(text))
        # Try to break at sentence boundary
        if end < len(text):
            # Look for sentence end
            for i in range(end, max(start + chunk_size // 2, end - 100), -1):
                if text[i] in '.!?':
                    end = i + 1
                    break
        chunks.append(text[start:end])
        start = end - overlap
        if start >= len(text):
            break
    return chunks


# ============================================================================
# Tool: read_document
# ============================================================================

@ToolRegistry.register("read_document")
class ReadDocumentTool(PolicyEnforcingTool):
    """Read and parse a document file (PDF, DOCX, TXT, MD, CSV, JSON, YAML, XML, Excel, source code)."""

    tool_id = "read_document"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="read_document",
            description=(
                "Read and parse a document file. Supports PDF, DOCX, TXT, MD, CSV, "
                "JSON, YAML, XML, Excel, and source code files. Returns extracted "
                "text, metadata, and structure information."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the document file",
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Maximum characters to return (default: 10000)",
                    },
                    "include_metadata": {
                        "type": "boolean",
                        "description": "Include file metadata (default: true)",
                    },
                    "chunk": {
                        "type": "boolean",
                        "description": "Return as chunks for large documents (default: false)",
                    },
                    "chunk_size": {
                        "type": "integer",
                        "description": "Chunk size in characters (default: 1000)",
                    },
                    "chunk_overlap": {
                        "type": "integer",
                        "description": "Chunk overlap in characters (default: 200)",
                    },
                },
                "required": ["path"],
            },
            category="document_intelligence",
            timeout_seconds=60.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="read_document",
                content="No path provided.",
                success=False,
            )

        max_chars = params.get("max_chars", 10000)
        include_metadata = params.get("include_metadata", True)
        chunk = params.get("chunk", False)
        chunk_size = params.get("chunk_size", 1000)
        chunk_overlap = params.get("chunk_overlap", 200)

        path = _resolve_path(path_str)
        if not path.exists() or not path.is_file():
            return ToolResult(
                tool_name="read_document",
                content=f"File not found: {path_str}",
                success=False,
            )

        # Check file size
        size = path.stat().st_size
        config = _get_doc_config()
        if size > config.max_document_size_mb * 1024 * 1024:
            return ToolResult(
                tool_name="read_document",
                content=f"File too large: {_format_size(size)} (max {config.max_document_size_mb} MB)",
                success=False,
            )

        # Parse document
        result = _parse_document(path)
        
        if "error" in result:
            return ToolResult(
                tool_name="read_document",
                content=f"Parse error: {result['error']}",
                success=False,
            )

        text = result.get("text", "")
        text, security_info = _sanitize_untrusted(text, str(path))

        # Truncate or chunk
        if chunk:
            chunks = _chunk_text(text, chunk_size, chunk_overlap)
            content = {
                "chunks": chunks,
                "chunk_count": len(chunks),
                "total_chars": len(text),
            }
            output = f"Document chunked into {len(chunks)} chunks (size: {chunk_size}, overlap: {chunk_overlap})"
        else:
            if len(text) > max_chars:
                text = text[:max_chars] + f"\n... (truncated, total {len(text)} chars)"
            content = text
            output = text

        metadata = {
            "path": str(path),
            "size": _format_size(size),
            "size_bytes": size,
            "extension": result.get("extension", ""),
            "language": _detect_language(path),
            "security": security_info,
        }
        if include_metadata and "metadata" in result:
            metadata["document_metadata"] = result["metadata"]
        if "functions" in result:
            metadata["functions"] = result["functions"]
        if "classes" in result:
            metadata["classes"] = result["classes"]
        if "imports" in result:
            metadata["imports"] = result["imports"]

        return ToolResult(
            tool_name="read_document",
            content=output,
            success=True,
            metadata=metadata,
        )


# ============================================================================
# Tool: search_documents
# ============================================================================

@ToolRegistry.register("search_documents")
class SearchDocumentsTool(PolicyEnforcingTool):
    """Search within document files for text patterns."""

    tool_id = "search_documents"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="search_documents",
            description=(
                "Search for text within document files across a directory. "
                "Parses each file and searches its content."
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
                        "description": "Root directory to search",
                    },
                    "extensions": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "File extensions to include (e.g., ['.pdf', '.docx', '.txt'])",
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum results (default: 20)",
                    },
                    "case_sensitive": {
                        "type": "boolean",
                        "description": "Case sensitive search (default: false)",
                    },
                    "use_regex": {
                        "type": "boolean",
                        "description": "Use regex (default: false)",
                    },
                },
                "required": ["pattern"],
            },
            category="document_intelligence",
            timeout_seconds=120.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        import re

        pattern = params.get("pattern", "")
        if not pattern:
            return ToolResult(
                tool_name="search_documents",
                content="No pattern provided.",
                success=False,
            )

        root_str = params.get("root")
        if not root_str:
            return ToolResult(
                tool_name="search_documents",
                content="No root directory provided.",
                success=False,
            )

        extensions = params.get("extensions")
        max_results = params.get("max_results", 20)
        case_sensitive = params.get("case_sensitive", False)
        use_regex = params.get("use_regex", False)

        root = _resolve_path(root_str)
        if not root.exists() or not root.is_dir():
            return ToolResult(
                tool_name="search_documents",
                content=f"Directory not found: {root_str}",
                success=False,
            )

        # Indexed content first; regex and unknown patterns still walk live.
        if not use_regex:
            from .graph_bridge import open_graph_store, search_content

            with open_graph_store() as graph:
                if graph is not None:
                    hits = search_content(
                        graph,
                        pattern,
                        root=str(root),
                        extensions=extensions,
                        limit=max_results,
                    )
                    if hits:
                        output_lines = [
                            f"Found {len(hits)} indexed match(es) for "
                            f"'{pattern}' in documents:"
                        ]
                        for hit in hits:
                            snippet = (hit["snippet"] or "").replace("\n", " ")
                            output_lines.append(f"  {hit['path']}: {snippet}")
                        return ToolResult(
                            tool_name="search_documents",
                            content="\n".join(output_lines),
                            success=True,
                            metadata={
                                "pattern": pattern,
                                "count": len(hits),
                                "results": hits,
                                "source": "graph",
                            },
                        )

        # Compile regex
        flags = 0 if case_sensitive else re.IGNORECASE
        if use_regex:
            try:
                regex = re.compile(pattern, flags)
            except re.error as e:
                return ToolResult(
                    tool_name="search_documents",
                    content=f"Invalid regex: {e}",
                    success=False,
                )
        else:
            regex = re.compile(re.escape(pattern), flags)

        config = _get_doc_config()
        supported_exts = set(config.supported_extensions)
        if extensions:
            supported_exts = supported_exts.intersection(set(extensions))

        results = []
        files_searched = 0

        def _search_dir(current: Path, depth: int):
            nonlocal files_searched
            if depth > 5:  # Limit depth for document search
                return
            try:
                for entry in current.iterdir():
                    if entry.is_file():
                        if entry.suffix.lower() in supported_exts:
                            files_searched += 1
                            try:
                                result = _parse_document(entry)
                                if "error" not in result:
                                    text = result.get("text", "")
                                    matches = list(regex.finditer(text))
                                    if matches:
                                        # Get context
                                        for match in matches[:3]:  # Max 3 matches per file
                                            start = max(0, match.start() - 100)
                                            end = min(len(text), match.end() + 100)
                                            context = text[start:end]
                                            results.append({
                                                "file": str(entry),
                                                "match": match.group(),
                                                "context": context,
                                                "position": match.start(),
                                            })
                                            if len(results) >= max_results:
                                                return
                            except Exception:
                                pass
                    elif entry.is_dir():
                        _search_dir(entry, depth + 1)
            except (PermissionError, OSError):
                pass

        _search_dir(root, 0)

        if not results:
            return ToolResult(
                tool_name="search_documents",
                content=f"No matches found for '{pattern}' in {files_searched} files.",
                success=True,
                metadata={"pattern": pattern, "files_searched": files_searched, "count": 0},
            )

        output_lines = [f"Found {len(results)} match(es) for '{pattern}' in {files_searched} file(s):"]
        for r in results:
            output_lines.append(f"\n  {r['file']}:")
            output_lines.append(f"    ...{r['context']}...")

        return ToolResult(
            tool_name="search_documents",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "pattern": pattern,
                "files_searched": files_searched,
                "count": len(results),
                "results": results,
            },
        )


# ============================================================================
# Tool: summarize_document
# ============================================================================

@ToolRegistry.register("summarize_document")
class SummarizeDocumentTool(PolicyEnforcingTool):
    """Generate a summary of a document using the LLM."""

    tool_id = "summarize_document"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="summarize_document",
            description=(
                "Generate a summary of a document. Reads the document and uses "
                "the LLM to create a concise summary."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the document file",
                    },
                    "max_length": {
                        "type": "integer",
                        "description": "Maximum summary length in words (default: 200)",
                    },
                    "focus": {
                        "type": "string",
                        "description": "Focus area for summary (e.g., 'key findings', 'technical details', 'action items')",
                    },
                },
                "required": ["path"],
            },
            category="document_intelligence",
            timeout_seconds=60.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="summarize_document",
                content="No path provided.",
                success=False,
            )

        max_length = params.get("max_length", 200)
        focus = params.get("focus", "")

        path = _resolve_path(path_str)
        if not path.exists():
            return ToolResult(
                tool_name="summarize_document",
                content=f"File not found: {path_str}",
                success=False,
            )

        # Parse document
        result = _parse_document(path)
        if "error" in result:
            return ToolResult(
                tool_name="summarize_document",
                content=f"Parse error: {result['error']}",
                success=False,
            )

        text = result.get("text", "")
        if not text.strip():
            return ToolResult(
                tool_name="summarize_document",
                content="Document appears to be empty.",
                success=False,
            )

        # Truncate if too long for LLM context
        max_text_chars = 8000
        if len(text) > max_text_chars:
            text = text[:max_text_chars] + "..."
        text, security_info = _sanitize_untrusted(text, str(path))

        # Build prompt for LLM
        focus_prompt = f" Focus on: {focus}." if focus else ""
        prompt = (
            f"Summarize the following document in approximately {max_length} words.{focus_prompt}\n\n"
            f"Document:\n{text}"
        )

        # Return the prompt - the orchestrator will use the LLM to generate the summary
        # This tool prepares the content and prompt for the LLM
        return ToolResult(
            tool_name="summarize_document",
            content=(
                f"Document prepared for summarization ({len(text)} chars). "
                f"Use the LLM to generate a {max_length}-word summary.{focus_prompt}"
            ),
            success=True,
            metadata={
                "path": str(path),
                "prompt": prompt,
                "text_length": len(text),
                "max_length": max_length,
                "focus": focus,
                "security": security_info,
            },
        )


# ============================================================================
# Tool: analyze_log_file
# ============================================================================

@ToolRegistry.register("analyze_log_file")
class AnalyzeLogFileTool(PolicyEnforcingTool):
    """Analyze log files for errors, patterns, and statistics."""

    tool_id = "analyze_log_file"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="analyze_log_file",
            description=(
                "Analyze a log file for errors, warnings, patterns, and statistics. "
                "Identifies error rates, common patterns, and anomalies."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the log file",
                    },
                    "max_lines": {
                        "type": "integer",
                        "description": "Maximum lines to analyze (default: 10000)",
                    },
                },
                "required": ["path"],
            },
            category="document_intelligence",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        import re

        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="analyze_log_file",
                content="No path provided.",
                success=False,
            )

        max_lines = params.get("max_lines", 10000)
        path = _resolve_path(path_str)
        if not path.exists():
            return ToolResult(
                tool_name="analyze_log_file",
                content=f"File not found: {path_str}",
                success=False,
            )

        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception as e:
            return ToolResult(
                tool_name="analyze_log_file",
                content=f"Read error: {e}",
                success=False,
            )

        if len(lines) > max_lines:
            lines = lines[-max_lines:]

        # Analyze
        total_lines = len(lines)
        error_count = 0
        warning_count = 0
        info_count = 0
        debug_count = 0
        error_patterns = []
        ip_addresses = set()
        timestamps = []

        # Common log patterns
        error_regex = re.compile(r'\b(ERROR|FATAL|CRITICAL|Exception|Error|Failed|FAIL)\b', re.IGNORECASE)
        warning_regex = re.compile(r'\b(WARN|WARNING)\b', re.IGNORECASE)
        info_regex = re.compile(r'\b(INFO|INFORMATION)\b', re.IGNORECASE)
        debug_regex = re.compile(r'\b(DEBUG|TRACE)\b', re.IGNORECASE)
        ip_regex = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        timestamp_regex = re.compile(r'\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}')

        for line in lines:
            if error_regex.search(line):
                error_count += 1
                error_patterns.append(line[:200])
            elif warning_regex.search(line):
                warning_count += 1
            elif info_regex.search(line):
                info_count += 1
            elif debug_regex.search(line):
                debug_count += 1

            ip_addresses.update(ip_regex.findall(line))
            ts_match = timestamp_regex.search(line)
            if ts_match:
                timestamps.append(ts_match.group())

        # Top error patterns
        from collections import Counter
        top_errors = Counter(error_patterns).most_common(5)

        output_lines = [
            f"Log Analysis: {path.name}",
            f"Lines analyzed: {total_lines}",
            f"Time range: {timestamps[0] if timestamps else 'unknown'} to {timestamps[-1] if timestamps else 'unknown'}",
            "",
            "Level Distribution:",
            f"  ERROR/CRITICAL: {error_count}",
            f"  WARNING: {warning_count}",
            f"  INFO: {info_count}",
            f"  DEBUG: {debug_count}",
        ]

        if top_errors:
            output_lines.append("\nTop Error Patterns:")
            for pattern, count in top_errors:
                output_lines.append(f"  ({count}x) {pattern[:150]}")

        if ip_addresses:
            output_lines.append(f"\nUnique IP Addresses: {len(ip_addresses)}")
            for ip in sorted(ip_addresses)[:10]:
                output_lines.append(f"  {ip}")

        content, security_info = _sanitize_untrusted(
            "\n".join(output_lines), str(path)
        )
        return ToolResult(
            tool_name="analyze_log_file",
            content=content,
            success=True,
            metadata={
                "total_lines": total_lines,
                "error_count": error_count,
                "warning_count": warning_count,
                "info_count": info_count,
                "debug_count": debug_count,
                "unique_ips": len(ip_addresses),
                "top_errors": top_errors,
                "security": security_info,
            },
        )


__all__ = [
    "ReadDocumentTool",
    "SearchDocumentsTool",
    "SummarizeDocumentTool",
    "AnalyzeLogFileTool",
]