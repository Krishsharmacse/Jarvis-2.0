"""Central policy boundary for PC Intelligence.

Every PC tool and the discovery scanner ask this module before touching the
filesystem. The policy is fail-closed: an unknown operation, a path that cannot
be canonicalised, a path outside every approved root, or a missing approval all
produce a denial.

This is the Phase 3 skeleton. Approval prompts, injection scanning, redaction,
and audit emission are completed in Phase 6; the hooks are present here so call
sites do not change later.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

from ..graph import identity

PathLike = Union[str, Path]

#: Directory names that are treated as credential stores even though the
#: file-pattern policy does not match them.
SENSITIVE_DIR_NAMES = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".azure",
        ".kube",
        ".docker",
        ".openjarvis",
    }
)


class Operation(str, Enum):
    READ = "read"
    SEARCH = "search"
    INDEX = "index"
    WRITE = "write"
    DELETE = "delete"
    EXECUTE = "execute"
    NETWORK = "network"


@dataclass(frozen=True)
class Decision:
    """Outcome of a policy check."""

    allowed: bool
    operation: Operation
    reason: str
    canonical_path: Optional[str] = None
    display_path: Optional[str] = None
    redact: bool = False

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "operation": self.operation.value,
            "reason": self.reason,
            "canonical_path": self.canonical_path,
            "display_path": self.display_path,
            "redact": self.redact,
        }


ApprovalCallback = Callable[[Operation, str], bool]
AuditCallback = Callable[[Decision, str], None]


def is_reparse_point(path: PathLike) -> bool:
    """True for symlinks and Windows reparse points (junctions, mount points)."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _is_sensitive_file(path: PathLike) -> bool:
    """Reuse the platform sensitivity policy, with a safe local fallback."""
    try:
        from openjarvis.security.file_policy import is_sensitive_file

        return bool(is_sensitive_file(path))
    except Exception:  # pragma: no cover - defensive fallback
        name = Path(path).name.lower()
        return name == ".env" or name.startswith(".env.") or name in {
            "id_rsa",
            "id_ed25519",
            ".npmrc",
            ".git-credentials",
        }


def is_sensitive_path(path: PathLike) -> bool:
    """True when a file pattern or any path component marks *path* sensitive."""
    if _is_sensitive_file(path):
        return True
    try:
        parts = Path(path).parts
    except (TypeError, ValueError):
        return True
    return any(part.lower() in SENSITIVE_DIR_NAMES for part in parts)


class PCPolicy:
    """Authorization decisions for PC Intelligence operations."""

    def __init__(
        self,
        allowed_roots: Iterable[PathLike],
        *,
        deny_sensitive: bool = True,
        deny_symlink_escape: bool = True,
        follow_junctions: bool = False,
        max_read_bytes: int = 33_554_432,
        max_index_bytes: int = 8_388_608,
        require_approval_for_index: bool = False,
        approval: Optional[ApprovalCallback] = None,
        audit: Optional[AuditCallback] = None,
    ) -> None:
        self._roots = tuple(
            identity.normalize_root(root) for root in allowed_roots
        )
        self.deny_sensitive = deny_sensitive
        self.deny_symlink_escape = deny_symlink_escape
        self.follow_junctions = follow_junctions
        self.max_read_bytes = max_read_bytes
        self.max_index_bytes = max_index_bytes
        self.require_approval_for_index = require_approval_for_index
        self._approval = approval
        self._audit = audit

    # -- construction ------------------------------------------------------

    @classmethod
    def from_config(
        cls,
        pc_config,
        security_config=None,
        *,
        roots: Optional[Iterable[PathLike]] = None,
        approval: Optional[ApprovalCallback] = None,
        audit: Optional[AuditCallback] = None,
    ) -> "PCPolicy":
        if roots is None:
            from ..graph.roots import resolve_roots

            roots = resolve_roots(
                pc_config, security_config=security_config
            ).roots
        section = pc_config.security
        return cls(
            roots,
            deny_sensitive=section.deny_sensitive,
            deny_symlink_escape=section.deny_symlink_escape,
            follow_junctions=section.follow_junctions,
            max_read_bytes=section.max_read_bytes,
            max_index_bytes=section.max_index_bytes,
            require_approval_for_index=section.require_approval_for_index,
            approval=approval,
            audit=audit,
        )

    # -- properties --------------------------------------------------------

    @property
    def allowed_roots(self) -> tuple[str, ...]:
        return self._roots

    # -- primitives --------------------------------------------------------

    def canonicalize(self, path: PathLike) -> Optional[str]:
        try:
            return identity.canonical_path(path)
        except (OSError, RuntimeError, ValueError, TypeError):
            return None

    def display(self, path: PathLike) -> str:
        try:
            return identity.display_path(path)
        except (OSError, RuntimeError, ValueError, TypeError):
            return str(path)

    def is_inside_roots(self, path: PathLike) -> bool:
        if not self._roots:
            return False
        return any(identity.is_within(path, root) for root in self._roots)

    def is_sensitive(self, path: PathLike) -> bool:
        return is_sensitive_path(path)

    # -- decisions ---------------------------------------------------------

    def authorize(
        self,
        operation: Operation | str,
        path: PathLike,
        *,
        size_bytes: Optional[int] = None,
        source: str = "tool",
    ) -> Decision:
        try:
            op = Operation(operation)
        except ValueError:
            return self._emit(
                self._deny(
                    Operation.READ, path, f"unknown operation: {operation!r}"
                ),
                source,
            )

        canonical = self.canonicalize(path)
        if canonical is None:
            return self._emit(
                self._deny(op, path, "path could not be canonicalized"), source
            )
        display = self.display(path)

        if op in (Operation.READ, Operation.SEARCH, Operation.INDEX):
            decision = self._authorize_read_like(
                op, path, canonical, display, size_bytes
            )
            if (
                decision.allowed
                and op is Operation.INDEX
                and self.require_approval_for_index
            ):
                approved = (
                    self._approval is not None
                    and self._approval(op, display)
                )
                if not approved:
                    decision = self._deny(
                        op, path, "indexing requires explicit approval"
                    )
            return self._emit(decision, source)

        if op in (Operation.WRITE, Operation.DELETE):
            if not self._roots:
                return self._emit(
                    self._deny(op, path, "no approved roots configured"),
                    source,
                )
            if not self.is_inside_roots(canonical):
                return self._emit(
                    self._deny(op, path, "path is outside approved roots"),
                    source,
                )
            if self.deny_sensitive and self.is_sensitive(path):
                return self._emit(
                    self._deny(op, path, "path is sensitive"), source
                )
            if self._approval is not None and self._approval(op, display):
                return self._emit(
                    self._allow(op, canonical, display, "approved"), source
                )
            return self._emit(
                self._deny(op, path, f"{op.value} requires explicit approval"),
                source,
            )

        # EXECUTE / NETWORK are never implied by a filesystem root.
        if self._approval is not None and self._approval(op, display):
            return self._emit(
                self._allow(op, canonical, display, "approved"), source
            )
        return self._emit(
            self._deny(op, path, f"{op.value} requires explicit approval"),
            source,
        )

    def authorize_metadata(
        self, path: PathLike, *, source: str = "scanner"
    ) -> Decision:
        """Authorize reading *metadata* (name, size, timestamps) only.

        Size limits do not apply: a metadata row is cheap and lets the graph
        report that a file exists even when its content is too large to index.
        """
        canonical = self.canonicalize(path)
        if canonical is None:
            return self._emit(
                self._deny(
                    Operation.INDEX, path, "path could not be canonicalized"
                ),
                source,
            )
        display = self.display(path)

        if not self._roots:
            return self._emit(
                self._deny(
                    Operation.INDEX, path, "no approved roots configured"
                ),
                source,
            )
        if not self.is_inside_roots(canonical):
            return self._emit(
                self._deny(
                    Operation.INDEX, path, "path is outside approved roots"
                ),
                source,
            )
        if (
            self.deny_symlink_escape
            and not self.follow_junctions
            and is_reparse_point(path)
        ):
            return self._emit(
                self._deny(
                    Operation.INDEX, path, "path is a reparse point"
                ),
                source,
            )
        if self.deny_sensitive and self.is_sensitive(path):
            return self._emit(
                self._deny(Operation.INDEX, path, "path is sensitive"),
                source,
            )
        return self._emit(
            self._allow(Operation.INDEX, canonical, display, "metadata allowed"),
            source,
        )

    # -- internals ---------------------------------------------------------

    def _authorize_read_like(
        self,
        op: Operation,
        path: PathLike,
        canonical: str,
        display: str,
        size_bytes: Optional[int],
    ) -> Decision:
        if not self._roots:
            return self._deny(op, path, "no approved roots configured")
        if not self.is_inside_roots(canonical):
            return self._deny(op, path, "path is outside approved roots")
        if (
            self.deny_symlink_escape
            and not self.follow_junctions
            and is_reparse_point(path)
        ):
            return self._deny(op, path, "path is a reparse point")
        if self.deny_sensitive and self.is_sensitive(path):
            return self._deny(op, path, "path is sensitive")

        if size_bytes is not None:
            if op is Operation.READ and size_bytes > self.max_read_bytes:
                return self._deny(
                    op,
                    path,
                    f"file is {size_bytes} bytes, above the read limit "
                    f"of {self.max_read_bytes}",
                )
            if op is Operation.INDEX and size_bytes > self.max_index_bytes:
                return self._deny(
                    op,
                    path,
                    f"file is {size_bytes} bytes, above the index limit "
                    f"of {self.max_index_bytes}",
                )

        return self._allow(op, canonical, display, "allowed")

    @staticmethod
    def _allow(
        op: Operation, canonical: str, display: str, reason: str
    ) -> Decision:
        return Decision(
            allowed=True,
            operation=op,
            reason=reason,
            canonical_path=canonical,
            display_path=display,
        )

    def _deny(
        self, op: Operation, path: PathLike, reason: str
    ) -> Decision:
        canonical = self.canonicalize(path)
        display = self.display(path)
        return Decision(
            allowed=False,
            operation=op,
            reason=reason,
            canonical_path=canonical,
            display_path=display,
        )

    def _emit(self, decision: Decision, source: str) -> Decision:
        if self._audit is not None:
            try:
                self._audit(decision, source)
            except Exception:  # pragma: no cover - audit must never break policy
                pass
        return decision


__all__ = [
    "Operation",
    "Decision",
    "PCPolicy",
    "SENSITIVE_DIR_NAMES",
    "is_reparse_point",
    "is_sensitive_path",
]
