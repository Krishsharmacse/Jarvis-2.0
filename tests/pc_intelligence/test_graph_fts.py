"""Full-text, symbol, embedding, and scan-state tests."""

from __future__ import annotations

from openjarvis.pc_intelligence.graph.models import Chunk, FileMetadata, Symbol
from tests.pc_intelligence.helpers import add_entity


def test_replace_chunks_and_search(store) -> None:
    add_entity(store, "f", name="auth.ts")
    store.replace_chunks(
        "f",
        [
            Chunk(
                entity_id="f",
                chunk_index=0,
                text="export function login() { /* authentication */ }",
            ),
            Chunk(entity_id="f", chunk_index=1, text="server.listen(3000)"),
        ],
    )

    hits = store.search_fts("authentication")
    assert len(hits) == 1
    hit = hits[0]
    assert hit.entity_id == "f"
    assert hit.name == "auth.ts"
    assert "[authentication]" in hit.snippet
    assert hit.rank > 0


def test_replace_chunks_removes_stale_text(store) -> None:
    add_entity(store, "f")
    store.replace_chunks(
        "f", [Chunk(entity_id="f", chunk_index=0, text="obsolete token")]
    )
    assert store.search_fts("obsolete")

    store.replace_chunks(
        "f", [Chunk(entity_id="f", chunk_index=0, text="replacement token")]
    )
    assert store.search_fts("obsolete") == []
    assert len(store.search_fts("replacement")) == 1


def test_clearing_chunks_clears_fts(store) -> None:
    add_entity(store, "f")
    store.replace_chunks(
        "f", [Chunk(entity_id="f", chunk_index=0, text="secret marker")]
    )
    assert store.search_fts("marker")

    store.replace_chunks("f", [])
    assert store.search_fts("marker") == []
    assert store.integrity_check()["fts"] == "ok"


def test_fts_query_is_safe_for_punctuation(store) -> None:
    add_entity(store, "f")
    store.replace_chunks(
        "f", [Chunk(entity_id="f", chunk_index=0, text="C++ and auth.ts")]
    )
    assert store.search_fts("C++")
    assert store.search_fts("auth.ts")


def test_symbols_upsert_and_list(store) -> None:
    add_entity(store, "f", name="auth.ts")
    symbol = Symbol(
        entity_id="f",
        symbol_type="function",
        name="login",
        qualified_name="auth.login",
        start_line=1,
        end_line=5,
        signature="login(user, password)",
        language="typescript",
    )
    first_id = store.upsert_symbol(symbol)
    second_id = store.upsert_symbol(
        Symbol(
            entity_id="f",
            symbol_type="function",
            name="login",
            qualified_name="auth.login",
            start_line=1,
            end_line=6,
            signature="login(user, password, otp)",
            language="typescript",
        )
    )
    assert first_id == second_id

    symbols = store.get_symbols("f")
    assert len(symbols) == 1
    assert symbols[0].end_line == 6
    assert symbols[0].signature.endswith("otp)")


def test_embeddings_pending_and_update(store) -> None:
    add_entity(store, "f")
    store.replace_chunks("f", [Chunk(entity_id="f", chunk_index=0, text="hello")])
    chunk = store.get_chunks("f")[0]

    embedding_id = store.set_embedding(
        "f", chunk_id=chunk.id, vector_id=-1, model="m", dim=384, model_version="v1"
    )
    pending = store.get_pending_embeddings()
    assert len(pending) == 1

    store.update_vector_id(embedding_id, 7)
    assert store.get_pending_embeddings() == []
    assert store.get_graph_statistics()["embeddings_total"] == 1


def test_find_by_hash(store) -> None:
    add_entity(store, "f1")
    add_entity(store, "f2")
    store.set_file_metadata(FileMetadata(entity_id="f1", content_hash="same"))
    store.set_file_metadata(FileMetadata(entity_id="f2", content_hash="same"))

    matches = store.find_by_hash("same")
    assert {e.entity_id for e in matches} == {"f1", "f2"}


def test_scan_state_and_errors(store) -> None:
    scan_id = store.begin_scan(root="C:/Users/test")
    assert store.get_index_state("scan_id") == scan_id
    assert store.get_index_state("scan_started") is not None

    store.record_scan_error(
        scan_id,
        path="C:/Users/test/locked",
        error_type="permission",
        message="access denied",
        root="C:/Users/test",
    )
    store.finish_scan(scan_id)

    assert store.get_index_state("scan_status") == "ok"
    assert store.get_graph_statistics()["scan_errors_total"] == 1
