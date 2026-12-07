"""Cheap change detection for incremental indexing.

A full SHA-256 of every file on every scan is wasteful. The quick hash combines
size, mtime, and the first/last 64 KiB, so an editor that rewrites the middle of
a large file still changes the full hash but a touch-only change usually does
not change the quick hash.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Optional

_EDGE_BYTES = 64 * 1024


def quick_hash(path: str | Path, info: Optional[os.stat_result] = None) -> str:
    """Hash size, mtime, and the first/last 64 KiB of *path*."""
    path = Path(path)
    try:
        info = info or path.stat()
    except OSError:
        return ""
    digest = hashlib.sha1()
    digest.update(str(info.st_size).encode("ascii"))
    digest.update(b":")
    digest.update(str(int(info.st_mtime * 1_000_000)).encode("ascii"))
    try:
        with open(path, "rb") as handle:
            head = handle.read(_EDGE_BYTES)
            digest.update(head)
            if info.st_size > _EDGE_BYTES * 2:
                handle.seek(-_EDGE_BYTES, os.SEEK_END)
                digest.update(handle.read(_EDGE_BYTES))
    except OSError:
        return ""
    return digest.hexdigest()


def full_hash(path: str | Path) -> str:
    """Streaming SHA-256 of the whole file."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    except OSError:
        return ""
    return digest.hexdigest()


__all__ = ["full_hash", "quick_hash"]
