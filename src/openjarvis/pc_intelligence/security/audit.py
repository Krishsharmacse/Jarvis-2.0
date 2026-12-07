"""Audit emission for PC Intelligence access decisions.

Reuses ``security.audit.AuditLogger`` (SQLite + hash chain) instead of writing
a second log format. Each allowed or denied policy decision becomes one event
with an ``pc_access`` action marker.
"""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:  # pragma: no cover - typing only
    from openjarvis.security.audit import AuditLogger

logger = logging.getLogger(__name__)

_AUDIT: Optional["PCAudit"] = None


class PCAudit:
    """Small facade over :class:`AuditLogger` for policy decisions."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        *,
        logger_: Optional[AuditLogger] = None,
        enabled: bool = True,
    ) -> None:
        self.enabled = enabled
        self._logger = logger_
        if db_path is None and not os.environ.get("OPENJARVIS_PC_AUDIT_DB"):
            # Imported lazily to avoid a cycle: core.config imports this package.
            from openjarvis.core.config import DEFAULT_CONFIG_DIR

            db_path = DEFAULT_CONFIG_DIR / "audit.db"
        self._db_path = Path(db_path or os.environ["OPENJARVIS_PC_AUDIT_DB"])

    @property
    def logger(self) -> "AuditLogger":
        if self._logger is None:
            from openjarvis.security.audit import AuditLogger

            self._logger = AuditLogger(self._db_path)
        return self._logger

    def record(
        self,
        decision,
        *,
        tool: str = "",
        operation: Optional[str] = None,
    ) -> None:
        if not self.enabled:
            return
        from openjarvis.security.types import SecurityEvent, SecurityEventType

        allowed = bool(getattr(decision, "allowed", False))
        reason = str(getattr(decision, "reason", ""))
        path = (
            getattr(decision, "display_path", None)
            or getattr(decision, "canonical_path", None)
            or ""
        )
        if not allowed and "sensitive" in reason.lower():
            event_type = SecurityEventType.SENSITIVE_FILE_BLOCKED
        elif allowed:
            event_type = SecurityEventType.TOOL_EXECUTED
        else:
            event_type = SecurityEventType.TOOL_BLOCKED
        action = "allowed" if allowed else "denied"
        preview = f"pc_access:{operation or 'read'}:{tool}:{path}:{reason}"[:400]
        event = SecurityEvent(
            event_type=event_type,
            timestamp=time.time(),
            content_preview=preview,
            action_taken=action,
        )
        try:
            self.logger.log(event)
        except Exception as exc:  # noqa: BLE001 - auditing must not break tools
            logger.warning("could not write PC audit event: %s", exc)

    def close(self) -> None:
        if self._logger is not None:
            try:
                self._logger.close()
            except Exception:  # noqa: BLE001
                pass
            self._logger = None


def get_audit() -> PCAudit:
    global _AUDIT
    if _AUDIT is None:
        _AUDIT = PCAudit()
    return _AUDIT


def set_audit(audit: Optional[PCAudit]) -> None:
    global _AUDIT
    _AUDIT = audit


__all__ = ["PCAudit", "get_audit", "set_audit"]
