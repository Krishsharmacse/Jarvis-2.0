"""Bounded traversal and dependency tests."""

from __future__ import annotations

from tests.pc_intelligence.helpers import add_edge, add_entity


def _build_project(store) -> None:
    add_entity(store, "drive:c", entity_type="drive", name="C:")
    add_entity(
        store,
        "dir:desktop",
        entity_type="directory",
        name="Desktop",
        parent_id="drive:c",
    )
    add_entity(
        store,
        "project:p",
        entity_type="project",
        name="proj",
        parent_id="dir:desktop",
    )
    add_entity(store, "file:a", name="a.ts", parent_id="project:p")
    add_entity(store, "file:b", name="b.ts", parent_id="project:p")
    add_entity(store, "file:c", name="c.ts", parent_id="project:p")

    add_edge(store, "file:a", "file:b", "IMPORTS")
    add_edge(store, "file:b", "file:c", "IMPORTS")
    add_edge(store, "file:c", "file:a", "IMPORTS")  # cycle
    add_edge(store, "project:p", "file:a", "CONTAINS")


def test_children_and_parent(store) -> None:
    _build_project(store)

    children = store.get_children("project:p")
    assert {c.entity_id for c in children} == {"file:a", "file:b", "file:c"}

    parent = store.get_parent("file:a")
    assert parent is not None
    assert parent.entity_id == "project:p"


def test_traverse_out_by_depth(store) -> None:
    _build_project(store)

    depth1 = store.traverse_graph("file:a", max_depth=1, direction="out")
    assert {e.entity_id for e in depth1.entities} == {"file:a", "file:b"}
    assert depth1.depths["file:a"] == 0
    assert depth1.depths["file:b"] == 1

    depth2 = store.traverse_graph("file:a", max_depth=2, direction="out")
    assert {e.entity_id for e in depth2.entities} == {"file:a", "file:b", "file:c"}


def test_traverse_terminates_on_cycle(store) -> None:
    _build_project(store)

    result = store.traverse_graph("file:a", max_depth=10, direction="out")
    assert {e.entity_id for e in result.entities} == {"file:a", "file:b", "file:c"}


def test_traverse_direction_in_and_both(store) -> None:
    _build_project(store)

    inbound = store.traverse_graph("file:b", max_depth=1, direction="in")
    assert {e.entity_id for e in inbound.entities} == {"file:b", "file:a"}

    both = store.traverse_graph("file:b", max_depth=1, direction="both")
    assert {e.entity_id for e in both.entities} == {"file:b", "file:a", "file:c"}


def test_traverse_relation_type_filter(store) -> None:
    _build_project(store)
    add_edge(store, "file:a", "file:c", "REFERENCES")

    imports_only = store.traverse_graph(
        "file:a", max_depth=1, direction="out", relation_types=["IMPORTS"]
    )
    assert {e.entity_id for e in imports_only.entities} == {"file:a", "file:b"}


def test_traverse_limit_marks_truncated(store) -> None:
    _build_project(store)
    result = store.traverse_graph("file:a", max_depth=2, direction="out", limit=2)
    assert len(result.entities) == 2
    assert result.truncated is True

    exact = store.traverse_graph("file:a", max_depth=1, direction="out", limit=2)
    assert len(exact.entities) == 2
    assert exact.truncated is False


def test_dependencies_direct_and_transitive(store) -> None:
    _build_project(store)

    direct = store.get_dependencies("file:a")
    assert {e.entity_id for e in direct} == {"file:b"}

    transitive = store.get_dependencies("file:a", transitive=True, max_depth=2)
    assert {e.entity_id for e in transitive} == {"file:b", "file:c"}


def test_dependents(store) -> None:
    _build_project(store)

    direct = store.get_dependents("file:b")
    assert {e.entity_id for e in direct} == {"file:a"}

    transitive = store.get_dependents("file:b", transitive=True, max_depth=2)
    assert {e.entity_id for e in transitive} == {"file:a", "file:c"}


def test_project_graph(store) -> None:
    _build_project(store)

    graph = store.get_project_graph("project:p", max_depth=1)
    assert {e.entity_id for e in graph.entities} == {
        "project:p",
        "file:a",
        "file:b",
        "file:c",
    }
    assert graph.depths["project:p"] == 0
    assert graph.depths["file:a"] == 1
    assert len(graph.relationships) == 4


def test_related_entities_deduplicates(store) -> None:
    _build_project(store)
    related = store.get_related_entities("file:a", direction="both", limit=10)
    ids = [e.entity_id for e in related]
    assert len(ids) == len(set(ids))
    assert {"file:b", "file:c", "project:p"} <= set(ids)
