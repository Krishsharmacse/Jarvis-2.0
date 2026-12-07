"""Deterministic text chunking for indexed files.

Chunks carry character offsets and 1-based line ranges so retrieval can cite a
location. The splitter prefers newline boundaries near the end of the window,
falls back to a hard character boundary, and always makes forward progress.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass


@dataclass(frozen=True)
class TextChunk:
    index: int
    text: str
    start_char: int
    end_char: int
    start_line: int
    end_line: int


def chunk_text(
    text: str,
    *,
    chunk_size: int = 1000,
    overlap: int = 200,
) -> list[TextChunk]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if overlap < 0 or overlap >= chunk_size:
        raise ValueError("overlap must be >= 0 and < chunk_size")
    if not text:
        return []

    line_starts = [0]
    for position, character in enumerate(text):
        if character == "\n":
            line_starts.append(position + 1)

    def line_of(position: int) -> int:
        # bisect_right gives a 1-based line number for the containing line.
        return bisect.bisect_right(line_starts, max(0, position))

    chunks: list[TextChunk] = []
    start = 0
    length = len(text)
    index = 0

    while start < length:
        end = min(start + chunk_size, length)
        if end < length:
            # Prefer the last newline in the final 40% of the window.
            window_start = start + int(chunk_size * 0.6)
            newline = text.rfind("\n", window_start, end)
            if newline != -1:
                end = newline + 1

        piece = text[start:end]
        if piece.strip():
            chunks.append(
                TextChunk(
                    index=index,
                    text=piece,
                    start_char=start,
                    end_char=end,
                    start_line=line_of(start),
                    end_line=line_of(max(start, end - 1)),
                )
            )
            index += 1

        if end >= length:
            break
        start = max(end - overlap, start + 1)

    return chunks


__all__ = ["TextChunk", "chunk_text"]
