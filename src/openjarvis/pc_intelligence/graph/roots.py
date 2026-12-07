"""Approved-root resolution for PC discovery.

Roots are derived in this order:

1. ``pc_intelligence.security.allowed_roots`` (authoritative when set),
   intersected with ``security.allowed_dirs`` when the platform allowlist is
   non-empty;
2. ``security.allowed_dirs`` when the PC list is empty;
3. explicit ``extra_roots`` supplied by the caller (for example a CLI
   ``--root`` flag).

``project_scan_dirs`` is deliberately **not** an authority: its defaults are
home-directory paths, and an indexer must never start scanning a user's home
because of a default. An empty result means nothing is scanned.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from . import identity


@dataclass(frozen=True)
class RootSet:
    roots: tuple[Path, ...] = ()
    authority: str = "none"
    warnings: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.roots)

    def as_strings(self) -> list[str]:
        return [str(root) for root in self.roots]


def _expand(raw: str | Path) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(str(raw))))


def _dedupe_nested(paths: Sequence[Path]) -> list[Path]:
    ordered = sorted(paths, key=lambda p: len(str(p)))
    kept: list[Path] = []
    for path in ordered:
        if any(identity.is_within(path, root) for root in kept):
            continue
        kept.append(path)
    return kept


def resolve_roots(
    pc_config,
    *,
    security_config=None,
    extra_roots: Iterable[str | Path] = (),
    must_exist: bool = True,
) -> RootSet:
    """Resolve the directories PC Intelligence is allowed to touch."""
    warnings: list[str] = []

    policy_roots = [
        str(root) for root in getattr(pc_config.security, "allowed_roots", []) or []
    ]
    platform_roots = [
        str(root)
        for root in (getattr(security_config, "allowed_dirs", []) or [])
    ]
    extras = [str(root) for root in extra_roots]

    if policy_roots:
        authority = "pc_security"
        candidates = list(policy_roots)
        if platform_roots:
            candidates = [
                candidate
                for candidate in candidates
                if any(
                    identity.is_within(candidate, platform)
                    for platform in platform_roots
                )
            ]
            if not candidates:
                warnings.append(
                    "pc_intelligence.security.allowed_roots is outside "
                    "security.allowed_dirs; nothing is approved"
                )
    elif platform_roots:
        authority = "platform_security"
        candidates = list(platform_roots)
    elif extras:
        authority = "explicit"
        candidates = list(extras)
        extras = []
    else:
        authority = "none"
        candidates = []

    for extra in extras:
        if authority in ("pc_security", "platform_security"):
            authority_roots = (
                candidates if authority == "pc_security" else platform_roots
            )
            if any(identity.is_within(extra, root) for root in authority_roots):
                candidates.append(str(extra))
            else:
                warnings.append(
                    f"extra root is outside the approved authority: {extra}"
                )
        else:
            candidates.append(str(extra))

    if not candidates:
        warnings.append("no approved roots configured; scanning is disabled")
        return RootSet((), "none", tuple(warnings))

    resolved: list[Path] = []
    seen: set[str] = set()
    for raw in candidates:
        path = _expand(raw)
        if must_exist and not path.exists():
            warnings.append(f"approved root does not exist: {path}")
            continue
        if must_exist and not path.is_dir():
            warnings.append(f"approved root is not a directory: {path}")
            continue
        canonical = identity.canonical_path(path)
        if canonical in seen:
            continue
        seen.add(canonical)
        resolved.append(path.resolve(strict=False))

    resolved = _dedupe_nested(resolved)

    if not resolved:
        warnings.append("no approved root passed validation; scanning is disabled")
        return RootSet((), "none", tuple(warnings))

    return RootSet(tuple(resolved), authority, tuple(warnings))


__all__ = ["RootSet", "resolve_roots"]
