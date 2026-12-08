"""Tests for confirm-before-open desktop tools."""

from __future__ import annotations

import importlib
import os
from unittest.mock import Mock

import pytest

from openjarvis.pc_intelligence.security import tool_guard
from openjarvis.pc_intelligence.security.policy import PCPolicy
from openjarvis.pc_intelligence.tools import apps
from openjarvis.pc_intelligence.tools.apps import (
    OpenAppTool,
    OpenPathTool,
    OpenWebsiteTool,
)


def _isolate_policy(monkeypatch, roots) -> None:
    monkeypatch.setattr(tool_guard, "_POLICY", PCPolicy(roots))
    monkeypatch.setattr(tool_guard, "get_audit", lambda: Mock())


def test_open_app_uses_allowlist_and_requires_confirmation(monkeypatch) -> None:
    launched = []
    monkeypatch.setattr(apps, "_launch_app", launched.append)

    result = OpenAppTool().execute(app="VS Code")

    assert result.success is True
    assert launched == ["vscode"]
    assert OpenAppTool().spec.requires_confirmation is True


def test_open_app_rejects_arbitrary_commands(monkeypatch) -> None:
    launch = Mock()
    monkeypatch.setattr(apps, "_launch_app", launch)

    result = OpenAppTool().execute(app="notepad.exe --help")

    assert result.success is False
    launch.assert_not_called()


@pytest.mark.skipif(os.name != "nt", reason="Windows Start Menu shortcut lookup")
def test_known_app_falls_back_to_start_menu_shortcut(monkeypatch) -> None:
    monkeypatch.setattr(apps, "_find_executable", lambda _app: None)
    monkeypatch.setattr(
        apps,
        "_open_start_menu_app",
        lambda name: name == "Google Chrome",
    )

    apps._launch_app("chrome")


def test_open_path_requires_allowed_root_and_blocks_executables(
    tmp_path, monkeypatch
) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    document = allowed / "notes.txt"
    document.write_text("test")
    executable = allowed / "program.exe"
    executable.write_text("not a real executable")
    _isolate_policy(monkeypatch, [allowed])
    open_path = Mock()
    monkeypatch.setattr(apps, "_open_path", open_path)

    opened = OpenPathTool().execute(path=str(document))
    blocked = OpenPathTool().execute(path=str(executable))

    assert opened.success is True
    assert blocked.success is False
    assert "executable or shortcut" in blocked.content
    open_path.assert_called_once_with(document.resolve())
    assert OpenPathTool().spec.requires_confirmation is True


def test_open_path_denies_outside_approved_roots(tmp_path, monkeypatch) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    _isolate_policy(monkeypatch, [allowed])
    open_path = Mock()
    monkeypatch.setattr(apps, "_open_path", open_path)

    result = OpenPathTool().execute(path=str(outside))

    assert result.success is False
    assert "Access denied" in result.content
    open_path.assert_not_called()


def test_open_website_accepts_http_and_rejects_other_schemes(monkeypatch) -> None:
    opened = Mock(return_value=True)
    monkeypatch.setattr(apps.webbrowser, "open", opened)

    valid = OpenWebsiteTool().execute(url="https://example.com")
    invalid = OpenWebsiteTool().execute(url="javascript:alert(1)")

    assert valid.success is True
    assert invalid.success is False
    assert opened.call_count == 1
    assert OpenWebsiteTool().spec.requires_confirmation is True


def test_desktop_tools_are_registered() -> None:
    from openjarvis.cli.ask import _PC_INTELLIGENCE_TOOLS, _build_tools
    from openjarvis.core.config import JarvisConfig
    from openjarvis.core.registry import ToolRegistry

    module = importlib.reload(apps)

    assert ToolRegistry.get("open_app") is module.OpenAppTool
    assert ToolRegistry.get("open_path") is module.OpenPathTool
    assert ToolRegistry.get("open_website") is module.OpenWebsiteTool
    assert {"open_app", "open_path", "open_website"} <= _PC_INTELLIGENCE_TOOLS
    tools = _build_tools(["open_app"], JarvisConfig(), None, "test-model")
    assert len(tools) == 1
    assert isinstance(tools[0], module.OpenAppTool)


@pytest.mark.skipif(os.name != "nt", reason="Windows Start Menu shortcut lookup")
def test_open_app_finds_installed_start_menu_shortcut(tmp_path, monkeypatch) -> None:
    programs = (
        tmp_path
        / "Roaming"
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
    )
    programs.mkdir(parents=True)
    (programs / "Spotify.lnk").touch()
    monkeypatch.setenv(
        "APPDATA",
        str(tmp_path / "Roaming"),
    )
    monkeypatch.setenv(
        "PROGRAMDATA",
        str(tmp_path / "ProgramData"),
    )
    monkeypatch.setattr(apps.os, "startfile", Mock(), raising=False)

    result = OpenAppTool().execute(app="Spotify")

    assert result.success is True
    apps.os.startfile.assert_called_once_with(str(programs / "Spotify.lnk"))
