"""Confirm-before-open tools for desktop applications, paths, and websites."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.pc_intelligence.security.policy import Operation
from openjarvis.pc_intelligence.security.tool_guard import (
    PolicyEnforcingTool,
    authorize_path,
)
from openjarvis.tools._stubs import ToolSpec

_APP_ALIASES = {
    "calculator": "calculator",
    "calc": "calculator",
    "notepad": "notepad",
    "text editor": "notepad",
    "file explorer": "file_explorer",
    "explorer": "file_explorer",
    "paint": "paint",
    "settings": "settings",
    "system settings": "settings",
    "task manager": "task_manager",
    "vscode": "vscode",
    "vs code": "vscode",
    "visual studio code": "vscode",
    "chrome": "chrome",
    "google chrome": "chrome",
    "edge": "edge",
    "microsoft edge": "edge",
    "firefox": "firefox",
    "browser": "browser",
}

_EXECUTABLES = {
    "calculator": ("calc.exe", "gnome-calculator", "kcalc"),
    "notepad": ("notepad.exe", "gedit", "mousepad"),
    "file_explorer": ("explorer.exe", "nautilus", "dolphin", "thunar"),
    "paint": ("mspaint.exe", "pinta"),
    "task_manager": ("taskmgr.exe", "gnome-system-monitor", "ksysguard"),
    "vscode": ("code.exe", "code"),
    "chrome": ("chrome.exe", "google-chrome", "chromium", "chrome"),
    "edge": ("msedge.exe", "microsoft-edge"),
    "firefox": ("firefox.exe", "firefox"),
    "settings": ("gnome-control-center", "systemsettings"),
}

_MAC_APP_NAMES = {
    "calculator": "Calculator",
    "notepad": "TextEdit",
    "file_explorer": "Finder",
    "paint": "Preview",
    "task_manager": "Activity Monitor",
    "vscode": "Visual Studio Code",
    "chrome": "Google Chrome",
    "edge": "Microsoft Edge",
    "firefox": "Firefox",
    "settings": "System Settings",
}

_APP_SHORTCUT_NAMES = {
    "vscode": ("Visual Studio Code", "VS Code"),
    "chrome": ("Google Chrome", "Chrome"),
    "edge": ("Microsoft Edge", "Edge"),
    "firefox": ("Mozilla Firefox", "Firefox"),
}

_EXECUTABLE_FILE_SUFFIXES = frozenset(
    {
        ".appx",
        ".bat",
        ".cmd",
        ".com",
        ".exe",
        ".hta",
        ".lnk",
        ".msi",
        ".msp",
        ".msix",
        ".ps1",
        ".psm1",
        ".reg",
        ".scr",
        ".vbs",
        ".url",
        ".wsh",
    }
)


def _normalize_app_name(value: str) -> str:
    return " ".join(value.casefold().replace("_", " ").replace("-", " ").split())


def _windows_app_paths(app: str) -> tuple[Path, ...]:
    roots = [
        Path(os.environ.get("PROGRAMFILES", "C:\\Program Files")),
        Path(os.environ.get("PROGRAMFILES(X86)", "C:\\Program Files (x86)")),
        Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")),
    ]
    relative_paths = {
        "vscode": (
            Path("Microsoft VS Code") / "Code.exe",
            Path("Programs") / "Microsoft VS Code" / "Code.exe",
        ),
        "chrome": (
            Path("Google") / "Chrome" / "Application" / "chrome.exe",
            Path("Programs") / "Google" / "Chrome" / "Application" / "chrome.exe",
        ),
        "edge": (
            Path("Microsoft") / "Edge" / "Application" / "msedge.exe",
        ),
        "firefox": (Path("Mozilla Firefox") / "firefox.exe",),
    }
    return tuple(
        root / relative
        for root in roots
        for relative in relative_paths.get(app, ())
    )


def _find_executable(app: str) -> str | None:
    for candidate in _EXECUTABLES.get(app, ()):
        executable = shutil.which(candidate)
        if executable and Path(executable).suffix.casefold() not in {".cmd", ".bat"}:
            return executable
    if os.name == "nt":
        for candidate in _windows_app_paths(app):
            if candidate.is_file():
                return str(candidate)
    return None


def _launch_app(app: str) -> None:
    if app == "browser":
        if not webbrowser.open("about:blank", new=2):
            raise OSError("the default browser could not be opened")
        return

    if app == "settings" and os.name == "nt":
        startfile = getattr(os, "startfile", None)
        if not callable(startfile):
            raise OSError("Windows app launching is unavailable")
        startfile("ms-settings:")
        return

    if sys.platform == "darwin":
        subprocess.Popen(
            ["open", "-a", _MAC_APP_NAMES[app]],
            shell=False,
            close_fds=True,
        )
        return

    executable = _find_executable(app)
    if executable is None:
        if os.name == "nt":
            for name in _APP_SHORTCUT_NAMES.get(app, ()):
                if _open_start_menu_app(name):
                    return
        raise FileNotFoundError(
            f"'{app}' is not installed or could not be found on this computer"
        )
    subprocess.Popen([executable], shell=False, close_fds=True)


def _open_path(path: Path) -> None:
    if os.name == "nt":
        startfile = getattr(os, "startfile", None)
        if not callable(startfile):
            raise OSError("Windows file opening is unavailable")
        startfile(str(path))
        return

    opener = "open" if sys.platform == "darwin" else "xdg-open"
    executable = shutil.which(opener)
    if executable is None:
        raise FileNotFoundError(f"required system opener '{opener}' was not found")
    subprocess.Popen([executable, str(path)], shell=False, close_fds=True)


def _open_start_menu_app(requested: str) -> bool:
    if os.name != "nt":
        return False
    normalized = _normalize_app_name(requested)
    if not normalized or any(char in requested for char in "\\/:*?\"<>|"):
        return False

    roots = (
        Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs",
        Path(os.environ.get("PROGRAMDATA", "C:\\ProgramData"))
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs",
    )
    for root in roots:
        if not root.is_dir():
            continue
        for shortcut in root.rglob("*.lnk"):
            if _normalize_app_name(shortcut.stem) != normalized:
                continue
            startfile = getattr(os, "startfile", None)
            if not callable(startfile):
                raise OSError("Windows app launching is unavailable")
            startfile(str(shortcut))
            return True
    return False


@ToolRegistry.register("open_app")
class OpenAppTool(PolicyEnforcingTool):
    """Launch a supported desktop app without accepting arbitrary commands."""

    tool_id = "open_app"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name=self.tool_id,
            description=(
                "Open a supported desktop application. Supported apps include "
                "Notepad, Calculator, File Explorer, Paint, Settings, Task "
                "Manager, VS Code, Chrome, Edge, Firefox, and the default "
                "browser. Other Windows apps can be opened by exact Start Menu "
                "name. Requires user confirmation; command strings are rejected."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "app": {
                        "type": "string",
                        "description": (
                            "Supported app name or alias, such as 'notepad' "
                            "or 'vscode'."
                        ),
                    }
                },
                "required": ["app"],
            },
            category="desktop",
            requires_confirmation=True,
        )

    def _execute(self, **params: Any) -> ToolResult:
        requested = str(params.get("app", "")).strip()
        app = _APP_ALIASES.get(_normalize_app_name(requested))
        try:
            if app is not None:
                _launch_app(app)
            elif not _open_start_menu_app(requested):
                raise FileNotFoundError(
                    f"'{requested}' was not found in the Windows Start Menu"
                )
        except OSError as exc:
            return ToolResult(
                tool_name=self.tool_id,
                content=f"Could not open '{requested}': {exc}",
                success=False,
            )
        return ToolResult(
            tool_name=self.tool_id,
            content=f"Opened {requested}.",
            success=True,
        )


@ToolRegistry.register("open_path")
class OpenPathTool(PolicyEnforcingTool):
    """Open an approved local file or folder in its associated application."""

    tool_id = "open_path"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name=self.tool_id,
            description=(
                "Open an existing file or folder using the operating system's "
                "default application. The path must be within an approved "
                "directory and requires user confirmation."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": (
                            "Absolute or home-relative path to an existing "
                            "file or folder."
                        ),
                    }
                },
                "required": ["path"],
            },
            category="desktop",
            requires_confirmation=True,
        )

    def _execute(self, **params: Any) -> ToolResult:
        requested = str(params.get("path", "")).strip()
        if not requested:
            return ToolResult(
                tool_name=self.tool_id,
                content="A file or folder path is required.",
                success=False,
            )
        try:
            path = Path(requested).expanduser().resolve(strict=True)
        except (OSError, RuntimeError, ValueError) as exc:
            return ToolResult(
                tool_name=self.tool_id,
                content=f"Cannot open '{requested}': {exc}",
                success=False,
            )

        decision = authorize_path(
            Operation.READ,
            str(path),
            tool=self.tool_id,
            audit=False,
        )
        if not decision.allowed:
            return ToolResult(
                tool_name=self.tool_id,
                content=f"Access denied: {decision.reason}",
                success=False,
            )
        if (
            path.is_file()
            and path.suffix.casefold() in _EXECUTABLE_FILE_SUFFIXES
        ):
            return ToolResult(
                tool_name=self.tool_id,
                content=(
                    f"'{path.name}' is an executable or shortcut. Use "
                    "'open_app' for supported applications instead."
                ),
                success=False,
            )
        if not path.is_file() and not path.is_dir():
            return ToolResult(
                tool_name=self.tool_id,
                content=f"'{requested}' is not a file or folder.",
                success=False,
            )
        try:
            _open_path(path)
        except OSError as exc:
            return ToolResult(
                tool_name=self.tool_id,
                content=f"Could not open '{path}': {exc}",
                success=False,
            )
        return ToolResult(
            tool_name=self.tool_id,
            content=f"Opened '{path}'.",
            success=True,
        )


@ToolRegistry.register("open_website")
class OpenWebsiteTool(PolicyEnforcingTool):
    """Open a validated HTTP(S) URL in the default browser."""

    tool_id = "open_website"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name=self.tool_id,
            description=(
                "Open an HTTP or HTTPS website in the default browser. "
                "Requires user confirmation; non-web URL schemes are rejected."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "HTTP(S) URL to open, such as https://example.com.",
                    }
                },
                "required": ["url"],
            },
            category="desktop",
            requires_confirmation=True,
        )

    def _execute(self, **params: Any) -> ToolResult:
        url = str(params.get("url", "")).strip()
        try:
            parsed = urlsplit(url)
        except ValueError:
            parsed = None
        if (
            parsed is None
            or parsed.scheme.casefold() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or any(ord(char) < 32 for char in url)
        ):
            return ToolResult(
                tool_name=self.tool_id,
                content=(
                    "Provide a valid HTTP or HTTPS URL without embedded "
                    "credentials."
                ),
                success=False,
            )
        try:
            opened = webbrowser.open(url, new=2)
        except (OSError, webbrowser.Error) as exc:
            return ToolResult(
                tool_name=self.tool_id,
                content=f"Could not open '{url}': {exc}",
                success=False,
            )
        if not opened:
            return ToolResult(
                tool_name=self.tool_id,
                content="The default browser could not be opened.",
                success=False,
            )
        return ToolResult(
            tool_name=self.tool_id,
            content=f"Opened {url}.",
            success=True,
        )


__all__ = ["OpenAppTool", "OpenPathTool", "OpenWebsiteTool"]
