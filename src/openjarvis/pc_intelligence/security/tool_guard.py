"""Central policy enforcement for PC Intelligence tools.

Every PC tool subclasses :class:`PolicyEnforcingTool`. Its ``execute`` checks
each path-like parameter against the process policy before the tool body runs,
so a tool cannot forget to authorize a caller-supplied ``root``. Tools that do
not touch the filesystem pass through unchanged.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Optional

from openjarvis.core.types import ToolResult
from openjarvis.tools._stubs import BaseTool

from .audit import get_audit
from .policy import Decision, Operation, PCPolicy

logger = logging.getLogger(__name__)

#: Parameters that name a filesystem location.
PATH_PARAM_NAMES = frozenset(
    {
        "path",
        "root",
        "directory",
        "dir",
        "folder",
        "file",
        "file_path",
        "filepath",
        "project_path",
        "repo_path",
        "target_path",
    }
)

#: Tools whose main effect is indexing rather than reading.
INDEX_TOOLS = frozenset({"index_directory", "rebuild_index"})

#: Tools that search or enumerate rather than read a single object.
SEARCH_TOOLS = frozenset(
    {
        "find_file",
        "find_folder",
        "search_files",
        "list_directory",
        "get_directory_tree",
        "get_recent_files",
        "find_large_files",
        "find_duplicate_files",
        "search_documents",
        "semantic_search",
        "detect_projects",
        "analyze_dependencies",
        "identify_entry_points",
        "inspect_git_repository",
        "generate_project_summary",
        "explain_project_architecture",
        "inspect_project",
    }
)

_POLICY: Optional[PCPolicy] = None
_POLICY_LOCK = threading.RLock()


def build_policy() -> PCPolicy:
    """Build a fail-closed policy from configuration. Never raises.

    Reads the main application config (``~/.openjarvis/config.toml``) so the
    user's ``[pc_intelligence.security]`` and ``[security].allowed_dirs``
    settings are actually honoured. Falls back to PC defaults, then to an
    empty (deny-all) policy.
    """
    try:
        from ..config import load_pc_intelligence_config

        main = None
        try:
            from openjarvis.core.config import load_config as _load_main

            main = _load_main()
        except Exception:  # noqa: BLE001 - fall back to PC defaults
            main = None

        pc_config = getattr(main, "pc_intelligence", None) if main else None
        if pc_config is None:
            pc_config = load_pc_intelligence_config()
        security_config = getattr(main, "security", None) if main else None
        return PCPolicy.from_config(pc_config, security_config=security_config)
    except Exception as exc:  # noqa: BLE001 - no roots means deny everything
        logger.warning("PC policy could not be built (%s); denying all", exc)
        return PCPolicy([])


def get_tool_policy() -> PCPolicy:
    global _POLICY
    with _POLICY_LOCK:
        if _POLICY is None:
            _POLICY = build_policy()
        return _POLICY


def set_tool_policy(policy: Optional[PCPolicy]) -> None:
    """Override the process policy (tests, CLI configuration)."""
    global _POLICY
    with _POLICY_LOCK:
        _POLICY = policy


def reset_tool_policy() -> None:
    set_tool_policy(None)


def operation_for_tool(name: str) -> Operation:
    if name in INDEX_TOOLS:
        return Operation.INDEX
    if name in SEARCH_TOOLS:
        return Operation.SEARCH
    return Operation.READ


def authorize_path(
    operation: Operation | str,
    path: str,
    *,
    tool: str = "tool",
    size_bytes: Optional[int] = None,
    audit: bool = True,
) -> Decision:
    """Authorize one path and emit an audit event when configured."""
    policy = get_tool_policy()
    try:
        decision = policy.authorize(
            operation, path, size_bytes=size_bytes, source=tool
        )
    except Exception as exc:  # noqa: BLE001 - fail closed
        decision = Decision(
            allowed=False,
            operation=Operation(operation)
            if not isinstance(operation, Operation)
            else operation,
            reason=f"policy error: {exc}",
            display_path=path,
        )
    if audit:
        get_audit().record(decision, tool=tool, operation=decision.operation.value)
    return decision


def authorize_params(
    tool: str,
    params: dict,
    *,
    operation: Optional[Operation] = None,
) -> Optional[Decision]:
    """Authorize every path-like parameter; return the first denial."""
    op = operation or operation_for_tool(tool)
    for key, value in params.items():
        if key not in PATH_PARAM_NAMES:
            continue
        if not isinstance(value, str) or not value.strip():
            continue
        decision = authorize_path(op, value, tool=tool)
        if not decision.allowed:
            return decision
    return None


class PolicyEnforcingTool(BaseTool):
    """Base class that gates path parameters before ``_execute`` runs."""

    def execute(self, **params: Any) -> ToolResult:
        name = getattr(self, "tool_id", "") or type(self).__name__
        denial = authorize_params(name, params)
        if denial is not None:
            return ToolResult(
                tool_name=name,
                content=f"Access denied: {denial.reason}",
                success=False,
            )
        return self._execute(**params)

    def _execute(self, **params: Any) -> ToolResult:  # pragma: no cover
        raise NotImplementedError(
            f"{type(self).__name__} must implement _execute()"
        )


def guarded_read_text(
    path: str,
    *,
    tool: str = "read_document",
    encoding: str = "utf-8",
) -> tuple[Optional[str], Optional[str]]:
    """Read a text file after authorization and size checks.

    Returns ``(text, denial_reason)``; exactly one is ``None``.
    """
    import os

    decision = authorize_path(Operation.READ, path, tool=tool)
    if not decision.allowed:
        return None, decision.reason
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        return None, f"cannot stat file: {exc}"
    if size > get_tool_policy().max_read_bytes:
        return None, (
            f"file is {size} bytes, above the read limit of "
            f"{get_tool_policy().max_read_bytes}"
        )
    try:
        with open(path, "r", encoding=encoding, errors="replace") as handle:
            return handle.read(), None
    except OSError as exc:
        return None, f"cannot read file: {exc}"


def allowed_roots() -> list[str]:
    """Approved roots for tools that previously fell back to the home dir."""
    return list(get_tool_policy().allowed_roots)


__all__ = [
    "INDEX_TOOLS",
    "PATH_PARAM_NAMES",
    "PolicyEnforcingTool",
    "SEARCH_TOOLS",
    "allowed_roots",
    "authorize_params",
    "authorize_path",
    "build_policy",
    "get_tool_policy",
    "guarded_read_text",
    "operation_for_tool",
    "reset_tool_policy",
    "set_tool_policy",
]
