"""Query understanding tests (pure, no database)."""

from __future__ import annotations

from openjarvis.pc_intelligence.retrieval.query_understanding import (
    normalize_query,
    understand_query,
)


def test_normalize_collapses_whitespace() -> None:
    assert normalize_query("  find   the\tfile  ") == "find the file"


def test_drive_path_is_detected() -> None:
    hints = understand_query(r"what is in C:\Users\me\project\auth.py")
    assert hints.path_like == r"C:\Users\me\project\auth.py"
    assert hints.conceptual is False


def test_forward_slash_path_is_detected() -> None:
    hints = understand_query("show me src/auth/login.ts")
    assert hints.path_like == "src/auth/login.ts"


def test_extension_is_extracted() -> None:
    hints = understand_query("find all *.py files")
    assert ".py" in hints.extensions


def test_multiple_extensions_are_unique() -> None:
    hints = understand_query("compare config.toml and config.yaml")
    assert hints.extensions == (".toml", ".yaml")


def test_snake_case_symbol_is_detected() -> None:
    hints = understand_query("where is authenticate_user defined")
    assert "authenticate_user" in hints.symbols
    assert hints.conceptual is False


def test_camel_case_symbol_is_detected() -> None:
    hints = understand_query("what calls parseRequest")
    assert "parseRequest" in hints.symbols


def test_dotted_symbol_is_detected() -> None:
    hints = understand_query("where is os.path.join used")
    assert "os.path.join" in hints.symbols


def test_plain_question_is_conceptual() -> None:
    hints = understand_query("how does authentication work")
    assert hints.conceptual is True
    assert hints.path_like is None


def test_quoted_phrase_makes_query_exact() -> None:
    hints = understand_query('find the text "connection refused"')
    assert hints.quoted_phrases == ("connection refused",)
    assert hints.conceptual is False


def test_known_project_is_recognised() -> None:
    hints = understand_query(
        "where is auth in Web3Task", known_projects=["Web3Task"]
    )
    assert hints.project_terms == ("Web3Task",)


def test_unknown_project_is_not_invented() -> None:
    hints = understand_query("where is auth", known_projects=["Web3Task"])
    assert hints.project_terms == ()


def test_empty_query_is_safe() -> None:
    hints = understand_query("   ")
    assert hints.normalized == ""
    assert hints.conceptual is True


def test_hints_serialise() -> None:
    data = understand_query("find auth.py").as_dict()
    assert data["path_like"] is None
    assert ".py" in data["extensions"]
