"""Shared fixtures for PC Intelligence tests.

Every test uses an isolated temporary directory; nothing touches the real
``~/.openjarvis`` database.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from openjarvis.pc_intelligence.graph import GraphStore


@pytest.fixture
def store(tmp_path: Path):
    graph = GraphStore(tmp_path / "graph.db")
    try:
        yield graph
    finally:
        graph.close()
