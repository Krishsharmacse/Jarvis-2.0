"""Text chunking tests."""

from __future__ import annotations

import pytest

from openjarvis.pc_intelligence.graph.chunking import chunk_text


def test_empty_text_yields_no_chunks() -> None:
    assert chunk_text("") == []


def test_whitespace_only_text_yields_no_chunks() -> None:
    assert chunk_text("   \n\t\n") == []


def test_short_text_is_one_chunk() -> None:
    chunks = chunk_text("hello\nworld\n", chunk_size=100, overlap=20)
    assert len(chunks) == 1
    assert chunks[0].index == 0
    assert chunks[0].text == "hello\nworld\n"
    assert chunks[0].start_char == 0
    assert chunks[0].end_char == 12
    assert chunks[0].start_line == 1
    assert chunks[0].end_line == 2


def test_long_text_splits_with_progress() -> None:
    text = ("line\n" * 500)
    chunks = chunk_text(text, chunk_size=100, overlap=20)
    assert len(chunks) > 1
    assert [chunk.index for chunk in chunks] == list(range(len(chunks)))
    for previous, current in zip(chunks, chunks[1:]):
        assert current.start_char > previous.start_char
        assert current.start_char <= previous.end_char
    assert chunks[-1].end_char == len(text)


def test_split_prefers_newline_boundaries() -> None:
    text = "a" * 90 + "\n" + "b" * 90
    chunks = chunk_text(text, chunk_size=100, overlap=0)
    assert chunks[0].text.endswith("\n")
    assert chunks[0].text == "a" * 90 + "\n"


def test_chunks_cover_all_text_without_overlap() -> None:
    text = "x" * 250
    chunks = chunk_text(text, chunk_size=100, overlap=0)
    assert "".join(chunk.text for chunk in chunks) == text


def test_line_numbers_track_offsets() -> None:
    text = "one\ntwo\nthree\nfour\nfive\n"
    chunks = chunk_text(text, chunk_size=12, overlap=0)
    assert chunks[0].start_line == 1
    for chunk in chunks:
        assert 1 <= chunk.start_line <= chunk.end_line <= 5


@pytest.mark.parametrize(
    ("chunk_size", "overlap"),
    [(0, 0), (-1, 0), (10, 10), (10, 11), (10, -1)],
)
def test_invalid_arguments_raise(chunk_size: int, overlap: int) -> None:
    with pytest.raises(ValueError):
        chunk_text("text", chunk_size=chunk_size, overlap=overlap)
