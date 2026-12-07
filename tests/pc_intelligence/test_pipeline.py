"""Graph-aware retrieval pipeline tests."""

from __future__ import annotations

import os

from openjarvis.pc_intelligence.config import RetrievalConfig
from openjarvis.pc_intelligence.graph.models import Chunk
from openjarvis.pc_intelligence.retrieval.pipeline import RetrievalPipeline
from openjarvis.pc_intelligence.security.policy import PCPolicy
from tests.pc_intelligence.helpers import add_edge, add_entity


def _file(store, entity_id, path, text, *, entity_type="file"):
    add_entity(
        store,
        entity_id,
        entity_type=entity_type,
        name=os.path.basename(str(path)),
        path=path,
    )
    store.replace_chunks(
        entity_id,
        [Chunk(entity_id=entity_id, chunk_index=0, text=text)],
    )


def test_keyword_query_returns_evidence(store, tmp_path) -> None:
    path = tmp_path / "auth.py"
    _file(store, "a", path, "def authenticate_user(): verify password")

    result = RetrievalPipeline(store).search("authenticate_user")
    assert [item.entity_id for item in result.evidence] == ["a"]
    assert result.evidence[0].excerpt
    assert "fts" in result.methods


def test_path_query_resolves_entity_without_chunks(store, tmp_path) -> None:
    path = tmp_path / "empty_config.toml"
    add_entity(store, "cfg", name="empty_config.toml", path=path)

    result = RetrievalPipeline(store).search(f"what is in {path}")
    assert [item.entity_id for item in result.evidence] == ["cfg"]
    assert "entity" in result.methods


def test_policy_denies_path_outside_roots(store, tmp_path) -> None:
    inside = tmp_path / "inside" / "auth.py"
    outside = tmp_path.parent / "outside_secret.py"
    _file(store, "in", inside, "authentication handler")
    _file(store, "out", outside, "authentication secret handler")

    policy = PCPolicy([tmp_path / "inside"])
    result = RetrievalPipeline(store, policy=policy).search("authentication")

    assert [item.entity_id for item in result.evidence] == ["in"]
    assert any(item["path"].endswith("outside_secret.py") for item in result.denied)


def test_sensitive_path_is_denied(store, tmp_path) -> None:
    path = tmp_path / ".ssh" / "id_rsa"
    _file(store, "secret", path, "authentication private key")

    policy = PCPolicy([tmp_path])
    result = RetrievalPipeline(store, policy=policy).search("authentication")
    assert result.evidence == []
    assert result.denied


def test_graph_expansion_marks_relationships(store, tmp_path) -> None:
    _file(store, "a", tmp_path / "auth.py", "authentication login handler")
    _file(store, "b", tmp_path / "server.py", "authentication server bootstrap")
    add_edge(store, "b", "a", "IMPORTS")

    result = RetrievalPipeline(store).search("authentication", expand_graph=True)
    by_id = {item.entity_id: item for item in result.evidence}
    assert "graph" in result.methods
    assert any(rel.entity_id == "a" for rel in by_id["b"].relationships)
    assert any(rel.relation == "imports" for rel in by_id["b"].relationships)


def test_graph_expansion_can_be_disabled(store, tmp_path) -> None:
    _file(store, "a", tmp_path / "auth.py", "authentication login handler")
    _file(store, "b", tmp_path / "server.py", "authentication server")
    add_edge(store, "b", "a", "IMPORTS")

    result = RetrievalPipeline(store).search("authentication", expand_graph=False)
    assert all(not item.relationships for item in result.evidence)


def test_project_hint_seeds_entity(store, tmp_path) -> None:
    project_path = tmp_path / "Web3Task"
    add_entity(
        store,
        "proj",
        entity_type="project",
        name="Web3Task",
        path=project_path,
    )

    result = RetrievalPipeline(store).search(
        "what is in Web3Task", known_projects=["Web3Task"]
    )
    assert "proj" in [item.entity_id for item in result.evidence]
    assert "entity" in result.methods


def test_limit_marks_truncated(store, tmp_path) -> None:
    _file(store, "a", tmp_path / "a.py", "authentication one")
    _file(store, "b", tmp_path / "b.py", "authentication two")

    result = RetrievalPipeline(store).search("authentication", limit=1)
    assert len(result.evidence) == 1
    assert result.truncated is True


def test_empty_query_returns_nothing(store) -> None:
    result = RetrievalPipeline(store).search("   ")
    assert result.evidence == []
    assert result.methods == ()


def test_context_budget_caps_excerpts(store, tmp_path) -> None:
    _file(store, "a", tmp_path / "a.py", "authentication " * 2000)

    config = RetrievalConfig(max_context_chars=1000)
    result = RetrievalPipeline(store, config=config).search("authentication")
    assert sum(len(item.excerpt) for item in result.evidence) <= 1000


def test_pipeline_never_walks_the_filesystem(store, tmp_path, monkeypatch) -> None:
    _file(store, "a", tmp_path / "auth.py", "authentication handler")

    def explode(*args, **kwargs):
        raise AssertionError("pipeline must not call os.scandir")

    monkeypatch.setattr(os, "scandir", explode)
    result = RetrievalPipeline(store).search("authentication")
    assert [item.entity_id for item in result.evidence] == ["a"]


def test_result_serialises(store, tmp_path) -> None:
    _file(store, "a", tmp_path / "auth.py", "authentication handler")
    data = RetrievalPipeline(store).search("authentication").as_dict()
    assert data["evidence"][0]["entity_id"] == "a"
    assert isinstance(data["hints"], dict)


def test_duplicate_hits_are_collapsed_by_entity(store, tmp_path) -> None:
    path = tmp_path / "auth.py"
    add_entity(store, "a", name="auth.py", path=path)
    store.replace_chunks(
        "a",
        [
            Chunk(entity_id="a", chunk_index=0, text="authentication login"),
            Chunk(entity_id="a", chunk_index=1, text="authentication logout"),
        ],
    )
    result = RetrievalPipeline(store).search("authentication")
    assert [item.entity_id for item in result.evidence] == ["a"]
