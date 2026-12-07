"""Cheap, deterministic query understanding for retrieval.

This module never touches the filesystem or the database. It turns a natural
language question into hints the pipeline can use to pick retrievers and to
resolve a project/path before any search happens.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

_WHITESPACE = re.compile(r"\s+")
_DRIVE_PATH = re.compile(r"^[A-Za-z]:[\\/]")
_PATH_SEPARATORS = ("\\", "/")
_EXTENSION = re.compile(r"\.([A-Za-z0-9]{1,8})$")
_CAMEL = re.compile(r"\b[a-z]+(?:[A-Z][a-z0-9]+)+\b")
_SNAKE = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")
_QUALIFIED = re.compile(r"\b[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+\b")
_QUOTED = re.compile(r"[\"'`]([^\"'`]{1,120})[\"'`]")

#: Tokens that look like code but are ordinary English in a question.
_STOPWORDS = frozenset(
    {
        "and",
        "the",
        "for",
        "with",
        "from",
        "that",
        "this",
        "what",
        "where",
        "which",
        "who",
        "how",
        "when",
        "why",
        "does",
        "did",
        "can",
        "could",
        "should",
        "would",
        "please",
        "find",
        "show",
        "tell",
        "give",
        "list",
        "search",
        "look",
        "file",
        "files",
        "folder",
        "folders",
        "project",
        "projects",
        "code",
        "using",
        "use",
        "used",
        "all",
        "any",
        "into",
        "over",
        "under",
        "about",
    }
)


@dataclass(frozen=True)
class QueryHints:
    """Signals extracted from a user query."""

    raw: str
    normalized: str
    path_like: Optional[str] = None
    extensions: Tuple[str, ...] = ()
    symbols: Tuple[str, ...] = ()
    project_terms: Tuple[str, ...] = ()
    quoted_phrases: Tuple[str, ...] = ()
    conceptual: bool = True

    def as_dict(self) -> dict:
        return {
            "raw": self.raw,
            "normalized": self.normalized,
            "path_like": self.path_like,
            "extensions": list(self.extensions),
            "symbols": list(self.symbols),
            "project_terms": list(self.project_terms),
            "quoted_phrases": list(self.quoted_phrases),
            "conceptual": self.conceptual,
        }


def normalize_query(query: str) -> str:
    return _WHITESPACE.sub(" ", (query or "").strip())


def _looks_like_path(token: str) -> bool:
    if _DRIVE_PATH.match(token) or token.startswith(("~/", "~\\")):
        return True
    if any(separator in token for separator in _PATH_SEPARATORS):
        # A bare ``a/b`` is still path-shaped; a URL-ish token is handled by the
        # caller stripping it, but treating it as a path is harmless here.
        return True
    return False


def _extension(token: str) -> Optional[str]:
    match = _EXTENSION.search(token.strip("\"'`()[]{}.,;:"))
    if not match:
        return None
    return "." + match.group(1).lower()


def _is_symbol(token: str) -> bool:
    stripped = token.strip("\"'`()[]{}.,;:")
    if len(stripped) < 3 or stripped.lower() in _STOPWORDS:
        return False
    if _SNAKE.fullmatch(stripped) or _CAMEL.fullmatch(stripped):
        return True
    if _QUALIFIED.fullmatch(stripped):
        # Dotted names are symbols when every segment is a plausible
        # identifier and the token is not a version number.
        segments = stripped.split(".")
        if len(segments) >= 2 and all(len(part) >= 2 for part in segments):
            return not all(part.isdigit() for part in segments)
    return False


def understand_query(
    query: str,
    *,
    known_projects: Iterable[str] = (),
) -> QueryHints:
    """Extract path, extension, symbol and project hints from *query*."""
    raw = query or ""
    normalized = normalize_query(raw)
    if not normalized:
        return QueryHints(raw=raw, normalized="", conceptual=True)

    tokens = normalized.split(" ")
    path_like: Optional[str] = None
    extensions: List[str] = []
    symbols: List[str] = []
    project_terms: List[str] = []

    for token in tokens:
        cleaned = token.strip("\"'`()[]{}.,;:")
        if not cleaned:
            continue
        if path_like is None and _looks_like_path(cleaned):
            path_like = cleaned
        extension = _extension(cleaned)
        if extension and extension not in extensions:
            extensions.append(extension)
        if _is_symbol(cleaned) and cleaned not in symbols:
            symbols.append(cleaned)

    lowered = normalized.lower()
    for project in known_projects:
        if not project:
            continue
        if project.lower() in lowered and project not in project_terms:
            project_terms.append(project)

    quoted = [match.group(1).strip() for match in _QUOTED.finditer(raw)]
    quoted = [phrase for phrase in quoted if phrase]

    # A query is conceptual unless it is anchored to an exact path, a quoted
    # phrase, or a code symbol. Extensions alone ("*.py") still benefit from
    # semantic retrieval.
    conceptual = not (path_like or quoted or symbols)

    return QueryHints(
        raw=raw,
        normalized=normalized,
        path_like=path_like,
        extensions=tuple(extensions),
        symbols=tuple(symbols),
        project_terms=tuple(project_terms),
        quoted_phrases=tuple(quoted),
        conceptual=conceptual,
    )


__all__ = ["QueryHints", "normalize_query", "understand_query"]
