"""PC Intelligence semantic search and indexing tools."""

from __future__ import annotations

import json
import os
import pickle
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.pc_intelligence.config import SemanticSearchConfig, load_pc_intelligence_config
from openjarvis.pc_intelligence.security.tool_guard import (
    PolicyEnforcingTool,
    authorize_path,
)
from openjarvis.tools._stubs import ToolSpec


_DEFAULT_CONFIG = load_pc_intelligence_config()


def _get_semantic_config() -> SemanticSearchConfig:
    try:
        from openjarvis.core.config import load_config
        main_config = load_config()
        if hasattr(main_config, 'pc_intelligence') and main_config.pc_intelligence:
            return main_config.pc_intelligence.semantic
    except Exception:
        pass
    return _DEFAULT_CONFIG


def _resolve_path(path: str) -> Path:
    return Path(path).expanduser().resolve()


# Lazy-loaded embedder
_embedder = None
_embedder_model_name = None


def _get_embedder(model_name: str = "all-MiniLM-L6-v2"):
    """Get or create sentence transformer embedder."""
    global _embedder, _embedder_model_name
    if _embedder is None or _embedder_model_name != model_name:
        try:
            from sentence_transformers import SentenceTransformer
            _embedder = SentenceTransformer(model_name)
            _embedder_model_name = model_name
        except Exception as e:
            return None, f"Failed to load embedder: {e}"
    return _embedder, None


# FAISS index management
class SemanticIndex:
    """FAISS-based semantic search index with SQLite metadata."""
    
    def __init__(self, index_path: str, metadata_db_path: str, dimension: int = 384):
        self.index_path = Path(index_path).expanduser()
        self.metadata_db_path = Path(metadata_db_path).expanduser()
        self.dimension = dimension
        self.index = None
        self._init_db()
        self._load_index()
    
    def _init_db(self):
        """Initialize SQLite metadata database."""
        self.metadata_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.metadata_db_path))
        conn.execute("""
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT UNIQUE NOT NULL,
                file_hash TEXT NOT NULL,
                file_size INTEGER,
                modified_time REAL,
                indexed_time REAL,
                chunk_count INTEGER DEFAULT 0,
                language TEXT,
                extension TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id INTEGER NOT NULL,
                chunk_index INTEGER NOT NULL,
                text TEXT NOT NULL,
                start_char INTEGER,
                end_char INTEGER,
                FOREIGN KEY (doc_id) REFERENCES documents (id)
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_chunks_doc_id ON chunks (doc_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_documents_path ON documents (file_path)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_documents_hash ON documents (file_hash)")
        conn.commit()
        conn.close()
    
    def _load_index(self):
        """Load FAISS index if exists."""
        try:
            import faiss
            if self.index_path.exists():
                self.index = faiss.read_index(str(self.index_path))
            else:
                self.index = faiss.IndexFlatIP(self.dimension)  # Inner product for cosine similarity
        except Exception:
            self.index = None
    
    def _save_index(self):
        """Save FAISS index."""
        if self.index is not None:
            self.index_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                import faiss
                faiss.write_index(self.index, str(self.index_path))
            except Exception:
                pass
    
    def _get_file_hash(self, file_path: Path) -> str:
        """Compute file hash for change detection."""
        import hashlib
        hasher = hashlib.sha256()
        try:
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(8192), b''):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return ""
    
    def add_document(self, file_path: Path, chunks: List[str], language: str = "") -> int:
        """Add document chunks to index."""
        if self.index is None:
            return 0
        
        import faiss
        import numpy as np
        
        file_hash = self._get_file_hash(file_path)
        stat = file_path.stat()
        
        conn = sqlite3.connect(str(self.metadata_db_path))
        
        # Check if already indexed with same hash
        cursor = conn.execute(
            "SELECT id, file_hash FROM documents WHERE file_path = ?",
            (str(file_path),)
        )
        existing = cursor.fetchone()
        
        if existing and existing[1] == file_hash:
            conn.close()
            return 0  # Already up to date
        
        # Remove old chunks if updating
        if existing:
            conn.execute("DELETE FROM chunks WHERE doc_id = ?", (existing[0],))
            doc_id = existing[0]
            conn.execute(
                "UPDATE documents SET file_hash=?, file_size=?, modified_time=?, indexed_time=?, chunk_count=?, language=?, extension=? WHERE id=?",
                (file_hash, stat.st_size, stat.st_mtime, time.time(), len(chunks), language, file_path.suffix.lower(), doc_id)
            )
        else:
            cursor = conn.execute(
                "INSERT INTO documents (file_path, file_hash, file_size, modified_time, indexed_time, chunk_count, language, extension) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (str(file_path), file_hash, stat.st_size, stat.st_mtime, time.time(), len(chunks), language, file_path.suffix.lower())
            )
            doc_id = cursor.lastrowid
        
        # Generate embeddings for chunks
        embedder, err = _get_embedder()
        if embedder is None:
            conn.close()
            return 0
        
        try:
            embeddings = embedder.encode(chunks, convert_to_numpy=True, normalize_embeddings=True)
            embeddings = embeddings.astype(np.float32)
            
            # Add to FAISS index
            start_idx = self.index.ntotal
            self.index.add(embeddings)
            
            # Store chunks in SQLite
            for i, (chunk_text, embedding) in enumerate(zip(chunks, embeddings)):
                conn.execute(
                    "INSERT INTO chunks (doc_id, chunk_index, text, start_char, end_char) VALUES (?, ?, ?, ?, ?)",
                    (doc_id, i, chunk_text, 0, len(chunk_text))
                )
            
            conn.commit()
            self._save_index()
            conn.close()
            return len(chunks)
        except Exception as e:
            conn.close()
            return 0
    
    def search(self, query: str, top_k: int = 10, threshold: float = 0.3) -> List[Dict[str, Any]]:
        """Search for similar chunks."""
        if self.index is None or self.index.ntotal == 0:
            return []
        
        import faiss
        import numpy as np
        
        embedder, err = _get_embedder()
        if embedder is None:
            return []
        
        try:
            query_embedding = embedder.encode([query], convert_to_numpy=True, normalize_embeddings=True)
            query_embedding = query_embedding.astype(np.float32)
            
            # Search
            scores, indices = self.index.search(query_embedding, min(top_k * 3, self.index.ntotal))
            
            # Get metadata for results
            conn = sqlite3.connect(str(self.metadata_db_path))
            results = []
            
            for score, idx in zip(scores[0], indices[0]):
                if score < threshold or idx == -1:
                    continue
                
                # Find which document and chunk this index corresponds to
                cursor = conn.execute(
                    """
                    SELECT c.text, c.chunk_index, d.file_path, d.language, d.extension
                    FROM chunks c
                    JOIN documents d ON c.doc_id = d.id
                    WHERE c.id = ?
                    """,
                    (int(idx) + 1,)  # SQLite IDs are 1-based, FAISS is 0-based
                )
                row = cursor.fetchone()
                if row:
                    results.append({
                        "text": row[0],
                        "chunk_index": row[1],
                        "file_path": row[2],
                        "language": row[3],
                        "extension": row[4],
                        "score": float(score),
                    })
                    if len(results) >= top_k:
                        break
            
            conn.close()
            return results
        except Exception:
            return []
    
    def remove_document(self, file_path: Path) -> bool:
        """Remove document from index (marks as deleted, rebuild needed for FAISS)."""
        conn = sqlite3.connect(str(self.metadata_db_path))
        cursor = conn.execute("SELECT id FROM documents WHERE file_path = ?", (str(file_path),))
        existing = cursor.fetchone()
        if existing:
            conn.execute("DELETE FROM chunks WHERE doc_id = ?", (existing[0],))
            conn.execute("DELETE FROM documents WHERE id = ?", (existing[0],))
            conn.commit()
            conn.close()
            return True
        conn.close()
        return False
    
    def get_stats(self) -> Dict[str, Any]:
        """Get index statistics."""
        conn = sqlite3.connect(str(self.metadata_db_path))
        cursor = conn.execute("SELECT COUNT(*) FROM documents")
        doc_count = cursor.fetchone()[0]
        cursor = conn.execute("SELECT COUNT(*) FROM chunks")
        chunk_count = cursor.fetchone()[0]
        cursor = conn.execute("SELECT SUM(file_size) FROM documents")
        total_size = cursor.fetchone()[0] or 0
        conn.close()
        
        return {
            "document_count": doc_count,
            "chunk_count": chunk_count,
            "total_size_bytes": total_size,
            "index_vectors": self.index.ntotal if self.index else 0,
            "dimension": self.dimension,
        }


# Global index instance
_semantic_index: Optional[SemanticIndex] = None


def _get_semantic_index() -> Optional[SemanticIndex]:
    """Get or create global semantic index."""
    global _semantic_index
    if _semantic_index is None:
        config = _get_semantic_config()
        if not config.semantic_search_enabled:
            return None
        try:
            _semantic_index = SemanticIndex(
                config.faiss_index_path,
                config.metadata_db_path,
            )
        except Exception:
            return None
    return _semantic_index


def _chunk_text(text: str, chunk_size: int = 1000, overlap: int = 200) -> List[str]:
    """Split text into overlapping chunks."""
    if len(text) <= chunk_size:
        return [text]
    
    chunks = []
    start = 0
    while start < len(text):
        end = min(start + chunk_size, len(text))
        if end < len(text):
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
# Tool: semantic_search
# ============================================================================

@ToolRegistry.register("semantic_search")
class SemanticSearchTool(PolicyEnforcingTool):
    """Search files by semantic meaning using vector embeddings."""

    tool_id = "semantic_search"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="semantic_search",
            description=(
                "Search for files by semantic meaning (not just keywords). "
                "Finds documents related to a concept, topic, or question. "
                "Examples: 'Find my deepfake audio project', 'Find documents about PostgreSQL optimization', "
                "'Find the Python project using FastAPI and MongoDB'."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Natural language search query (e.g., 'deepfake audio detection project')",
                    },
                    "top_k": {
                        "type": "integer",
                        "description": "Number of results to return (default: 10)",
                    },
                    "threshold": {
                        "type": "number",
                        "description": "Similarity threshold 0-1 (default: 0.3)",
                    },
                    "filter_extension": {
                        "type": "string",
                        "description": "Filter by file extension (e.g., '.py', '.pdf')",
                    },
                },
                "required": ["query"],
            },
            category="semantic_search",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        query = params.get("query", "")
        if not query:
            return ToolResult(
                tool_name="semantic_search",
                content="No query provided.",
                success=False,
            )

        top_k = params.get("top_k", 10)
        threshold = params.get("threshold", 0.3)
        filter_ext = params.get("filter_extension")

        index = _get_semantic_index()
        if index is None:
            return ToolResult(
                tool_name="semantic_search",
                content="Semantic search not available. Enable in config and ensure sentence-transformers and faiss-cpu are installed.",
                success=False,
            )

        results = index.search(query, top_k=top_k, threshold=threshold)

        # Re-check every hit: an index built earlier must not surface content
        # that the current policy denies.
        from openjarvis.pc_intelligence.security.policy import Operation

        results = [
            r
            for r in results
            if authorize_path(
                Operation.READ, r.get("file_path", ""), tool="semantic_search"
            ).allowed
        ]

        # Filter by extension if requested
        if filter_ext:
            results = [r for r in results if r.get("extension", "").lower() == filter_ext.lower()]

        if not results:
            return ToolResult(
                tool_name="semantic_search",
                content=f"No semantic matches found for: {query}",
                success=True,
                metadata={"query": query, "count": 0, "results": []},
            )

        output_lines = [f"Semantic search results for: '{query}'"]
        for i, r in enumerate(results, 1):
            output_lines.append(f"\n{i}. {r['file_path']} (score: {r['score']:.3f})")
            output_lines.append(f"   {r['text'][:200]}...")

        return ToolResult(
            tool_name="semantic_search",
            content="\n".join(output_lines),
            success=True,
            metadata={"query": query, "count": len(results), "results": results},
        )


# ============================================================================
# Tool: index_directory
# ============================================================================

@ToolRegistry.register("index_directory")
class IndexDirectoryTool(PolicyEnforcingTool):
    """Index a directory for semantic search."""

    tool_id = "index_directory"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="index_directory",
            description=(
                "Index a directory for semantic search. Parses supported files, "
                "chunks text, generates embeddings, and stores in vector index."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory path to index",
                    },
                    "recursive": {
                        "type": "boolean",
                        "description": "Index recursively (default: true)",
                    },
                    "extensions": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "File extensions to index (default: all supported)",
                    },
                    "force_reindex": {
                        "type": "boolean",
                        "description": "Force reindex even if unchanged (default: false)",
                    },
                },
                "required": ["path"],
            },
            category="semantic_search",
            timeout_seconds=300.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="index_directory",
                content="No path provided.",
                success=False,
            )

        recursive = params.get("recursive", True)
        extensions = params.get("extensions")
        force_reindex = params.get("force_reindex", False)

        path = _resolve_path(path_str)
        if not path.exists() or not path.is_dir():
            return ToolResult(
                tool_name="index_directory",
                content=f"Directory not found: {path_str}",
                success=False,
            )

        index = _get_semantic_index()
        if index is None:
            return ToolResult(
                tool_name="index_directory",
                content="Semantic indexing not available. Enable in config.",
                success=False,
            )

        config = _get_semantic_config()
        supported_exts = set(config.supported_extensions)
        if extensions:
            supported_exts = supported_exts.intersection(set(extensions))

        # Import document parser
        from openjarvis.pc_intelligence.tools.document import _parse_document, _detect_language

        indexed_count = 0
        chunk_count = 0
        error_count = 0
        denied_count = 0

        from openjarvis.pc_intelligence.security.policy import Operation
        from openjarvis.pc_intelligence.security.redaction import Redactor

        redactor = Redactor()

        def _index_dir(current: Path, depth: int):
            nonlocal indexed_count, chunk_count, error_count, denied_count
            if depth > 10:
                return
            try:
                for entry in current.iterdir():
                    if entry.is_file():
                        if entry.suffix.lower() not in supported_exts:
                            continue
                        try:
                            size = entry.stat().st_size
                        except OSError:
                            error_count += 1
                            continue
                        decision = authorize_path(
                            Operation.INDEX,
                            str(entry),
                            tool="index_directory",
                            size_bytes=size,
                        )
                        if not decision.allowed:
                            denied_count += 1
                            continue
                        try:
                            result = _parse_document(entry)
                            if "error" not in result:
                                text = redactor.redact(
                                    result.get("text", "")
                                ).text
                                if text.strip():
                                    language = _detect_language(entry)
                                    chunks = _chunk_text(text, config.document_chunk_size, config.document_chunk_overlap)
                                    added = index.add_document(entry, chunks, language)
                                    if added > 0:
                                        indexed_count += 1
                                        chunk_count += added
                        except Exception:
                            error_count += 1
                    elif entry.is_dir() and recursive:
                        _index_dir(entry, depth + 1)
            except (PermissionError, OSError):
                pass

        _index_dir(path, 0)

        stats = index.get_stats()
        
        output_lines = [
            f"Indexing complete for: {path}",
            f"Files indexed: {indexed_count}",
            f"Chunks created: {chunk_count}",
            f"Errors: {error_count}",
            f"Denied by policy: {denied_count}",
            f"Total documents in index: {stats['document_count']}",
            f"Total chunks in index: {stats['chunk_count']}",
        ]

        return ToolResult(
            tool_name="index_directory",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "path": str(path),
                "files_indexed": indexed_count,
                "chunks_created": chunk_count,
                "errors": error_count,
                "denied": denied_count,
                "total_documents": stats['document_count'],
                "total_chunks": stats['chunk_count'],
            },
        )


# ============================================================================
# Tool: get_index_stats
# ============================================================================

@ToolRegistry.register("get_index_stats")
class GetIndexStatsTool(PolicyEnforcingTool):
    """Get semantic index statistics."""

    tool_id = "get_index_stats"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_index_stats",
            description="Get statistics about the semantic search index.",
            parameters={
                "type": "object",
                "properties": {},
                "required": [],
            },
            category="semantic_search",
            timeout_seconds=10.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        index = _get_semantic_index()
        if index is None:
            return ToolResult(
                tool_name="get_index_stats",
                content="Semantic index not available.",
                success=False,
            )

        stats = index.get_stats()
        
        output_lines = [
            "Semantic Index Statistics:",
            f"  Documents: {stats['document_count']}",
            f"  Chunks: {stats['chunk_count']}",
            f"  Total size: {stats['total_size_bytes'] / (1024*1024):.1f} MB",
            f"  Index vectors: {stats['index_vectors']}",
            f"  Embedding dimension: {stats['dimension']}",
        ]

        return ToolResult(
            tool_name="get_index_stats",
            content="\n".join(output_lines),
            success=True,
            metadata=stats,
        )


# ============================================================================
# Tool: rebuild_index
# ============================================================================

@ToolRegistry.register("rebuild_index")
class RebuildIndexTool(PolicyEnforcingTool):
    """Rebuild the semantic index from scratch."""

    tool_id = "rebuild_index"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="rebuild_index",
            description="Rebuild the semantic search index from scratch (clears existing index).",
            parameters={
                "type": "object",
                "properties": {
                    "confirm": {
                        "type": "boolean",
                        "description": "Confirm rebuild (required: true)",
                    },
                },
                "required": ["confirm"],
            },
            category="semantic_search",
            timeout_seconds=10.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        confirm = params.get("confirm", False)
        if not confirm:
            return ToolResult(
                tool_name="rebuild_index",
                content="Rebuild requires confirm=true",
                success=False,
            )

        config = _get_semantic_config()
        index_path = Path(config.faiss_index_path).expanduser()
        metadata_path = Path(config.metadata_db_path).expanduser()

        # Remove existing files
        for p in [index_path, metadata_path]:
            try:
                if p.exists():
                    p.unlink()
            except Exception:
                pass

        global _semantic_index
        _semantic_index = None

        # Reinitialize
        index = _get_semantic_index()
        if index is None:
            return ToolResult(
                tool_name="rebuild_index",
                content="Failed to rebuild index.",
                success=False,
            )

        return ToolResult(
            tool_name="rebuild_index",
            content="Semantic index rebuilt successfully (empty).",
            success=True,
            metadata={"status": "rebuilt"},
        )


__all__ = [
    "SemanticSearchTool",
    "IndexDirectoryTool",
    "GetIndexStatsTool",
    "RebuildIndexTool",
]