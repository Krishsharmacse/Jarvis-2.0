"""FAISS vector index with SQLite as the authoritative mapping.

``entity_embeddings.vector_id`` is the only link between a FAISS row and a
chunk. Rows are never assumed to equal SQLite ids, so a rebuild can renumber
them safely. Deleted or stale rows resolve to ``None`` and are skipped.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

_INDEX_CACHE: dict[str, "VectorIndex"] = {}
_INDEX_LOCK = threading.RLock()


class VectorIndexError(RuntimeError):
    """FAISS is unavailable or the on-disk index is incompatible."""


class VectorIndex:
    """A process-wide ``IndexFlatIP`` over normalised vectors."""

    def __init__(self, path: str | Path, dim: int = 0) -> None:
        self.path = Path(path).expanduser()
        self.dim = int(dim)
        self._index = None
        self._lock = threading.RLock()
        self.last_used = time.time()

    # -- lifecycle ---------------------------------------------------------

    def _load_faiss(self):
        try:
            import faiss  # noqa: F401
        except Exception as exc:  # noqa: BLE001 - optional dependency
            raise VectorIndexError(
                "faiss-cpu is not installed; vector search is unavailable"
            ) from exc
        return faiss

    def _ensure(self, dim: int = 0):
        self.last_used = time.time()
        if self._index is not None:
            return self._index
        faiss = self._load_faiss()
        if self.path.exists():
            index = faiss.read_index(str(self.path))
            if dim and index.d != dim:
                raise VectorIndexError(
                    f"index dimension {index.d} != embedding dimension {dim}"
                )
            self.dim = int(index.d)
            self._index = index
            return index
        if not self.dim and dim:
            self.dim = int(dim)
        if not self.dim:
            raise VectorIndexError("embedding dimension is unknown")
        self._index = faiss.IndexFlatIP(self.dim)
        return self._index

    @property
    def size(self) -> int:
        if self._index is None and self.path.exists():
            try:
                self._ensure()
            except VectorIndexError:
                return 0
        return int(self._index.ntotal) if self._index is not None else 0

    # -- operations --------------------------------------------------------

    def add(self, vectors: Sequence[Sequence[float]]) -> List[int]:
        if not vectors:
            return []
        with self._lock:
            import numpy as np

            array = np.asarray(vectors, dtype="float32")
            if array.ndim != 2:
                raise VectorIndexError("vectors must be a 2-D array")
            index = self._ensure(array.shape[1])
            if array.shape[1] != index.d:
                raise VectorIndexError(
                    f"vector dimension {array.shape[1]} != index dimension {index.d}"
                )
            start = int(index.ntotal)
            index.add(array)
            return list(range(start, start + len(vectors)))

    def search(
        self, vector: Sequence[float], k: int = 20
    ) -> List[Tuple[int, float]]:
        if self._index is None and self.path.exists():
            self._ensure()
        if self._index is None or self._index.ntotal == 0:
            return []
        with self._lock:
            import numpy as np

            self.last_used = time.time()
            query = np.asarray([vector], dtype="float32")
            limit = min(max(1, k), int(self._index.ntotal))
            scores, ids = self._index.search(query, limit)
        return [
            (int(row), float(score))
            for row, score in zip(ids[0], scores[0])
            if int(row) >= 0
        ]

    def save(self) -> None:
        if self._index is None:
            return
        faiss = self._load_faiss()
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(self.path.suffix + ".tmp")
            faiss.write_index(self._index, str(temporary))
            temporary.replace(self.path)

    def reset(self) -> None:
        with self._lock:
            self._index = None
            if self.path.exists():
                self.path.unlink()
            self._index = self._load_faiss().IndexFlatIP(self.dim)

    def release(self) -> None:
        """Drop the in-memory FAISS handle; the file and SQLite stay intact."""
        with self._lock:
            self._index = None


def release_idle_indexes(
    max_idle_seconds: float = 300.0, *, now: Optional[float] = None
) -> int:
    """Release FAISS handles that have not been used for *max_idle_seconds*."""
    current = time.time() if now is None else now
    released = 0
    with _INDEX_LOCK:
        for index in _INDEX_CACHE.values():
            if (
                index._index is not None
                and current - index.last_used >= max_idle_seconds
            ):
                index.release()
                released += 1
    return released


def get_index(path: str | Path, dim: int = 0) -> VectorIndex:
    """Return the process-wide index for *path*."""
    key = str(Path(path).expanduser().resolve(strict=False))
    with _INDEX_LOCK:
        index = _INDEX_CACHE.get(key)
        if index is None:
            index = VectorIndex(key, dim)
            _INDEX_CACHE[key] = index
        elif dim and not index.dim:
            index.dim = int(dim)
        return index


def clear_index_cache() -> None:
    with _INDEX_LOCK:
        _INDEX_CACHE.clear()


# -- synchronisation with SQLite -------------------------------------------


def index_chunks(
    store,
    index: VectorIndex,
    embedder,
    *,
    model: Optional[str] = None,
    batch_size: int = 32,
    limit: Optional[int] = None,
) -> dict:
    """Embed chunks that have no current vector, preserving existing rows."""
    model = model or getattr(embedder, "model_name", "unknown")
    rows = store.iter_chunks_for_index(limit=limit or 100_000)
    pending = []
    for row in rows:
        embedding = store.get_embedding_for_chunk(row["id"], model)
        if embedding is None or embedding["vector_id"] < 0:
            pending.append(row)

    embedded = 0
    for start in range(0, len(pending), max(1, batch_size)):
        batch = pending[start : start + max(1, batch_size)]
        vectors = embedder.embed([row["text"] for row in batch])
        rows_added = index.add(vectors)
        for row, vector_id in zip(batch, rows_added):
            embedding_id = store.set_embedding(
                row["entity_id"],
                chunk_id=row["id"],
                vector_id=-1,
                model=model,
                dim=len(vectors[0]),
                model_version=getattr(embedder, "model_version", ""),
            )
            store.update_vector_id(embedding_id, vector_id)
            embedded += 1

    if embedded:
        index.save()
    return {"chunks": len(rows), "pending": len(pending), "embedded": embedded}


def rebuild_index(
    store,
    index: VectorIndex,
    embedder,
    *,
    model: Optional[str] = None,
    batch_size: int = 32,
    limit: Optional[int] = None,
) -> dict:
    """Rebuild FAISS from SQLite and rewrite every ``vector_id``."""
    model = model or getattr(embedder, "model_name", "unknown")
    store.clear_embeddings(model=model)
    index.reset()

    rows = store.iter_chunks_for_index(limit=limit or 100_000)
    embedded = 0
    for start in range(0, len(rows), max(1, batch_size)):
        batch = rows[start : start + max(1, batch_size)]
        vectors = embedder.embed([row["text"] for row in batch])
        vector_ids = index.add(vectors)
        for row, vector_id in zip(batch, vector_ids):
            store.set_embedding(
                row["entity_id"],
                chunk_id=row["id"],
                vector_id=vector_id,
                model=model,
                dim=len(vectors[0]),
                model_version=getattr(embedder, "model_version", ""),
            )
            embedded += 1

    index.save()
    return {"chunks": len(rows), "embedded": embedded, "index_size": index.size}


def search_index(
    store,
    index: VectorIndex,
    embedder,
    query: str,
    *,
    k: int = 20,
) -> Tuple[List[tuple], int]:
    """Return ``(entity, chunk, score)`` hits and a stale-row count."""
    vector = embedder.embed([query])[0]
    hits = []
    stale = 0
    for vector_id, score in index.search(vector, k=k):
        embedding = store.get_embedding_by_vector_id(vector_id)
        if embedding is None:
            stale += 1
            continue
        chunk = store.get_chunk(embedding["chunk_id"])
        entity = store.get_entity(embedding["entity_id"])
        if chunk is None or entity is None:
            stale += 1
            continue
        hits.append((entity, chunk, score))
    return hits, stale


__all__ = [
    "VectorIndex",
    "VectorIndexError",
    "clear_index_cache",
    "get_index",
    "index_chunks",
    "rebuild_index",
    "release_idle_indexes",
    "search_index",
]
