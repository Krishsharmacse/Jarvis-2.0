"""Deterministic entity identity for the PC knowledge graph.

IDs are derived from the entity kind and a canonical key so that the same
filesystem object always maps to the same row. Rename handling keeps the ID
stable and rewrites ``canonical_path`` instead (see ``GraphStore.rename_entity``).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Union

PathLike = Union[str, Path]


def canonical_path(path: PathLike) -> str:
    """Return the comparison form of *path*.

    ``Path.resolve(strict=False)`` removes ``..`` and makes the path absolute
    without requiring it to exist. ``os.path.normcase`` then lowercases and
    normalises separators on Windows, so ``C:\\Foo`` and ``c:/foo`` compare
    equal. The original spelling is preserved separately for display.
    """
    resolved = Path(path).expanduser().resolve(strict=False)
    return os.path.normcase(str(resolved))


def display_path(path: PathLike) -> str:
    """Return the absolute path with the user's original casing."""
    return str(Path(path).expanduser().resolve(strict=False))


def path_hash(path: PathLike) -> str:
    """SHA-1 of the canonical path (40 hex chars)."""
    return hashlib.sha1(canonical_path(path).encode("utf-8")).hexdigest()


def normalize_root(path: PathLike) -> str:
    """Canonical root form without a trailing separator (except drive roots)."""
    root = canonical_path(path)
    if len(root) > 3:
        root = root.rstrip(os.sep)
    return root


def is_within(path: PathLike, root: PathLike) -> bool:
    """Return True when *path* is *root* or a descendant of it.

    Both values are canonicalised first, so ``..`` segments and Windows case
    differences cannot escape the comparison.
    """
    candidate = canonical_path(path)
    boundary = normalize_root(root)
    if candidate == boundary:
        return True
    if boundary.endswith(os.sep):
        return candidate.startswith(boundary)
    return candidate.startswith(boundary + os.sep)


def _short_hash(value: str, length: int = 20) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest()[:length]


def file_entity_id(path: PathLike, *, namespace: str = "pc") -> str:
    """Stable ID for a file or directory entity."""
    return f"file:{_short_hash(namespace + ':' + canonical_path(path))}"


def project_entity_id(path: PathLike, *, namespace: str = "pc") -> str:
    """Stable ID for a project rooted at *path*."""
    return f"project:{_short_hash(namespace + ':' + canonical_path(path))}"


def drive_entity_id(letter: str) -> str:
    """Stable ID for a drive, e.g. ``drive:c``."""
    return f"drive:{letter.rstrip(':').lower()}"


def document_entity_id(file_id: str) -> str:
    """A document view over an existing file entity."""
    return f"doc:{file_id}"


def package_entity_id(ecosystem: str, name: str) -> str:
    """Stable ID for an external package, independent of any project."""
    return f"pkg:{ecosystem.lower()}:{name.lower()}"


def api_entity_id(method: str, route: str) -> str:
    """Stable ID for an HTTP route."""
    return f"api:{method.upper()}:{route}"


def symbol_entity_id(
    file_id: str,
    qualified_name: str,
    start_line: int | None,
) -> str:
    """Stable ID for a code symbol inside a file.

    The line number is part of the key: two methods with the same name in the
    same file are distinct symbols.
    """
    key = f"{file_id}:{qualified_name}:{start_line if start_line is not None else -1}"
    return f"symbol:{_short_hash(key, 24)}"


__all__ = [
    "canonical_path",
    "display_path",
    "path_hash",
    "normalize_root",
    "is_within",
    "file_entity_id",
    "project_entity_id",
    "drive_entity_id",
    "document_entity_id",
    "package_entity_id",
    "api_entity_id",
    "symbol_entity_id",
]
