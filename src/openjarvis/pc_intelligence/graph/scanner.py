"""Bounded, policy-gated discovery for the PC knowledge graph.

The scanner is read-only towards the filesystem. It writes metadata for every
allowed entry, extracts text for a conservative set of text/code extensions
below the size limit, and never follows symlinks or junctions. Reparse points
are recorded as skipped entries; following them is left to a later phase.

Every stop condition (time, file budget, cancellation) is reported; a partial
scan is never presented as a complete one.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import stat
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional, Sequence

from ..security.policy import Operation, PCPolicy
from . import hashing, identity
from .chunking import chunk_text
from .errors import NoApprovedRootsError, ScanInProgressError
from .models import Chunk, Entity, FileMetadata

TEXT_EXTENSIONS = frozenset(
    {
        ".txt",
        ".md",
        ".rst",
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".jsx",
        ".tsx",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".sql",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sass",
        ".sh",
        ".bat",
        ".cmd",
        ".ps1",
        ".java",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cc",
        ".cs",
        ".go",
        ".rs",
        ".rb",
        ".php",
        ".swift",
        ".kt",
        ".xml",
        ".log",
        ".csv",
        ".tsv",
    }
)

DEFAULT_EXCLUDED_NAMES = frozenset(
    {
        "node_modules",
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "dist",
        "build",
        "target",
        "htmlcov",
        ".idea",
        ".vscode",
        "appdata",
        "programdata",
        "windows",
        "program files",
        "program files (x86)",
        "$recycle.bin",
        "system volume information",
        "onedrive",
        ".ssh",
        ".aws",
        ".gnupg",
        ".azure",
        ".kube",
        ".docker",
        ".openjarvis",
    }
)

DEFAULT_EXCLUDED_FRAGMENTS = tuple(
    os.path.normcase(fragment + os.sep)
    for fragment in (
        "AppData",
        "Windows",
        "ProgramData",
        "Program Files",
        "Program Files (x86)",
        "$Recycle.Bin",
        "System Volume Information",
        "OneDrive",
        ".git",
        "node_modules",
        ".venv",
        "__pycache__",
        ".openjarvis",
    )
)


def _rss_mb() -> float:
    """Resident set size in MiB; ``0`` when psutil is unavailable."""
    try:
        import psutil

        return psutil.Process().memory_info().rss / (1024 * 1024)
    except Exception:  # noqa: BLE001 - the guard is best-effort
        return 0.0


@dataclass(slots=True)
class ScanOptions:
    max_depth: int = 10
    max_files: int = 5_000
    max_seconds: float = 60.0
    max_index_bytes: int = 8_388_608
    max_read_bytes: int = 33_554_432
    max_rss_mb: int = 1_500
    checkpoint_every: int = 200
    store_denied_paths: bool = True
    content_extensions: frozenset[str] = field(
        default_factory=lambda: TEXT_EXTENSIONS
    )
    excluded_names: frozenset[str] = field(
        default_factory=lambda: DEFAULT_EXCLUDED_NAMES
    )
    excluded_globs: tuple[str, ...] = ()
    excluded_fragments: tuple[str, ...] = field(
        default_factory=lambda: DEFAULT_EXCLUDED_FRAGMENTS
    )

    @classmethod
    def from_config(cls, pc_config) -> "ScanOptions":
        filesystem = pc_config.filesystem
        security = pc_config.security

        names = set(DEFAULT_EXCLUDED_NAMES)
        globs: list[str] = []
        fragments = set(DEFAULT_EXCLUDED_FRAGMENTS)

        for raw in filesystem.search_exclusions:
            entry = str(raw).strip()
            if not entry:
                continue
            lowered = entry.lower()
            if "*" in entry or "?" in entry:
                globs.append(lowered)
            elif "/" in entry or "\\" in entry:
                fragments.add(os.path.normcase(entry.replace("/", os.sep)))
            else:
                names.add(lowered)

        max_depth = max(
            1, min(int(filesystem.max_search_depth), int(security.max_scan_depth))
        )
        max_seconds = max(0.1, float(security.max_scan_seconds))
        max_index_bytes = max(0, int(security.max_index_bytes))
        max_read_bytes = max(0, int(security.max_read_bytes))
        max_rss_mb = 1_500

        limits = getattr(pc_config, "limits", None)
        if limits is not None:
            max_seconds = min(max_seconds, max(0.1, float(limits.max_scan_seconds)))
            max_index_bytes = min(
                max_index_bytes, max(0, int(limits.max_index_file_bytes))
            )
            max_read_bytes = min(
                max_read_bytes, max(0, int(limits.max_file_bytes))
            )
            max_rss_mb = max(0, int(limits.max_rss_mb))

        return cls(
            max_depth=max_depth,
            max_files=max(1, int(security.max_scan_files)),
            max_seconds=max_seconds,
            max_index_bytes=max_index_bytes,
            max_read_bytes=max_read_bytes,
            max_rss_mb=max_rss_mb,
            store_denied_paths=bool(security.store_denied_paths),
            excluded_names=frozenset(names),
            excluded_globs=tuple(globs),
            excluded_fragments=tuple(fragments),
        )


@dataclass(slots=True)
class ScanReport:
    scan_id: str
    roots: list[str]
    files_seen: int = 0
    dirs_seen: int = 0
    metadata_count: int = 0
    content_count: int = 0
    denied_count: int = 0
    unchanged_count: int = 0
    error_count: int = 0
    skipped_count: int = 0
    chunks_added: int = 0
    chunks_updated: int = 0
    chunks_removed: int = 0
    truncated: bool = False
    cancelled: bool = False
    stop_reason: str = "completed"
    elapsed_seconds: float = 0.0
    previous_cursor: str = ""
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "roots": list(self.roots),
            "files_seen": self.files_seen,
            "dirs_seen": self.dirs_seen,
            "metadata_count": self.metadata_count,
            "content_count": self.content_count,
            "denied_count": self.denied_count,
            "unchanged_count": self.unchanged_count,
            "error_count": self.error_count,
            "skipped_count": self.skipped_count,
            "chunks_added": self.chunks_added,
            "chunks_updated": self.chunks_updated,
            "chunks_removed": self.chunks_removed,
            "truncated": self.truncated,
            "cancelled": self.cancelled,
            "stop_reason": self.stop_reason,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "previous_cursor": self.previous_cursor,
            "warnings": list(self.warnings),
        }


class Scanner:
    """Walk approved roots and populate the graph."""

    def __init__(
        self,
        store,
        policy: PCPolicy,
        config=None,
        *,
        options: Optional[ScanOptions] = None,
        roots: Optional[Iterable[str | Path]] = None,
        root_warnings: Sequence[str] = (),
    ) -> None:
        self.store = store
        self.policy = policy
        self.config = config
        if options is None:
            options = (
                ScanOptions.from_config(config)
                if config is not None
                else ScanOptions()
            )
        self.options = options
        self.roots = [Path(root) for root in (roots or [])]
        self.root_warnings = list(root_warnings)
        self._seen_dirs: set[object] = set()
        self._scan_id = ""
        self._active_root: Path | None = None
        self._start = 0.0

    @classmethod
    def from_config(
        cls,
        store,
        policy: PCPolicy,
        pc_config,
        *,
        security_config=None,
        options: Optional[ScanOptions] = None,
        extra_roots: Iterable[str | Path] = (),
    ) -> "Scanner":
        from .roots import resolve_roots

        root_set = resolve_roots(
            pc_config, security_config=security_config, extra_roots=extra_roots
        )
        return cls(
            store,
            policy,
            pc_config,
            options=options,
            roots=root_set.roots,
            root_warnings=root_set.warnings,
        )

    # -- public API --------------------------------------------------------

    def scan(
        self,
        roots: Optional[Iterable[str | Path]] = None,
        *,
        cancel_event: Optional[threading.Event] = None,
        scan_id: Optional[str] = None,
    ) -> ScanReport:
        selected = [
            Path(root) for root in (roots if roots is not None else self.roots)
        ]
        if not selected:
            raise NoApprovedRootsError(
                "; ".join(self.root_warnings) or "no approved roots configured"
            )

        scan_id = scan_id or uuid.uuid4().hex
        self._acquire_scan_lock(scan_id)
        self._scan_id = scan_id
        self._active_root = selected[0]
        self._start = time.monotonic()
        self._seen_dirs = set()

        report = ScanReport(scan_id=scan_id, roots=[str(root) for root in selected])
        cursor = self.store.get_index_state("scan_cursor")
        if cursor:
            report.previous_cursor = cursor

        self.store.begin_scan(root=str(selected[0]), scan_id=scan_id)
        try:
            for root in selected:
                self._active_root = root
                reason = self._walk_root(root, report, cancel_event)
                if reason is not None:
                    report.stop_reason = reason
                    report.truncated = reason in ("timeout", "max_files", "max_rss")
                    report.cancelled = reason == "cancelled"
                    if report.truncated:
                        report.warnings.append(
                            f"scan stopped early ({reason}); results are partial"
                        )
                    elif reason == "cancelled":
                        report.warnings.append("scan cancelled; results are partial")
                    break
        finally:
            report.elapsed_seconds = time.monotonic() - self._start
            self.store.finish_scan(scan_id, status=report.stop_reason)
            if (
                report.stop_reason == "completed"
                and not report.truncated
                and not report.cancelled
            ):
                # A finished scan has no resume point; keep the cursor only
                # when the walk stopped early.
                self.store.set_index_state("scan_cursor", "")
            self._release_scan_lock()

        return report

    # -- walking -----------------------------------------------------------

    def _walk_root(
        self,
        root: Path,
        report: ScanReport,
        cancel_event: Optional[threading.Event],
    ) -> Optional[str]:
        decision = self.policy.authorize(Operation.SEARCH, root, source="scanner")
        if not decision.allowed:
            self._record_error(report, root, "policy_denied", decision.reason)
            return None

        root_id = self._ensure_directory(root, parent_id=None)
        stack: list[tuple[Path, int, str]] = [(root, 0, root_id)]
        last_path = root

        while stack:
            reason = self._stop_reason(report, cancel_event)
            if reason is not None:
                self._checkpoint(last_path, report)
                return reason

            current, depth, parent_id = stack.pop()
            last_path = current
            try:
                entries = sorted(
                    os.scandir(current), key=lambda entry: entry.name.lower()
                )
            except OSError as exc:
                self._record_error(report, current, "os_error", str(exc))
                continue

            for entry in entries:
                reason = self._stop_reason(report, cancel_event)
                if reason is not None:
                    self._checkpoint(current, report)
                    return reason

                path = Path(entry.path)
                if self._is_excluded(path, entry.name, root):
                    report.skipped_count += 1
                    continue

                if self._is_reparse(entry):
                    self._record_error(
                        report,
                        path,
                        "reparse_skip",
                        "reparse point not followed",
                        count_error=False,
                    )
                    report.skipped_count += 1
                    continue

                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    is_file = entry.is_file(follow_symlinks=False)
                except OSError as exc:
                    self._record_error(report, path, "os_error", str(exc))
                    continue

                if is_dir:
                    report.dirs_seen += 1
                    if depth >= self.options.max_depth:
                        report.skipped_count += 1
                        continue
                    if not self._mark_visited(path):
                        report.skipped_count += 1
                        continue
                    dir_decision = self.policy.authorize_metadata(
                        path, source="scanner"
                    )
                    if not dir_decision.allowed:
                        report.denied_count += 1
                        self._record_error(
                            report,
                            path,
                            "policy_denied",
                            dir_decision.reason,
                            count_error=False,
                        )
                        continue
                    child_id = self._ensure_directory(path, parent_id)
                    stack.append((path, depth + 1, child_id))
                elif is_file:
                    report.files_seen += 1
                    self._process_file(path, entry, parent_id, report)
                    if report.files_seen % self.options.checkpoint_every == 0:
                        self._checkpoint(current, report)
                else:
                    report.skipped_count += 1

            self._checkpoint(current, report)

        return None

    def _process_file(
        self,
        path: Path,
        entry: os.DirEntry,
        parent_id: str,
        report: ScanReport,
    ) -> None:
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError as exc:
            self._record_error(report, path, "stat_error", str(exc))
            return

        metadata_decision = self.policy.authorize_metadata(
            path, source="scanner"
        )
        if not metadata_decision.allowed:
            report.denied_count += 1
            self._record_error(
                report,
                path,
                "policy_denied",
                metadata_decision.reason,
                count_error=False,
            )
            if self.options.store_denied_paths:
                self._upsert_file(
                    path,
                    parent_id,
                    info,
                    index_status="denied",
                    access_status="denied",
                    extraction_status="denied",
                )
            return

        entity_id = identity.file_entity_id(path)
        existing = self.store.get_file_metadata(entity_id)
        if self._unchanged(existing, info):
            self.store.mark_scanned(entity_id)
            report.unchanged_count += 1
            return

        quick = hashing.quick_hash(path, info)
        stored_hash = self.store.get_file_hash(entity_id)
        if (
            quick
            and stored_hash is not None
            and stored_hash["quick_hash"] == quick
            and existing is not None
        ):
            self.store.mark_scanned(entity_id)
            report.unchanged_count += 1
            return

        self._upsert_file(
            path,
            parent_id,
            info,
            index_status="metadata",
            access_status="ok",
            extraction_status="none",
        )
        report.metadata_count += 1
        self.store.set_file_hash(
            entity_id,
            size_bytes=info.st_size,
            mtime=info.st_mtime,
            quick_hash=quick or None,
        )

        suffix = path.suffix.lower()
        if suffix not in self.options.content_extensions:
            return
        if info.st_size > self.options.max_index_bytes:
            return

        index_decision = self.policy.authorize(
            Operation.INDEX, path, size_bytes=info.st_size, source="scanner"
        )
        if not index_decision.allowed:
            return

        text, digest, _truncated = _read_text(
            path, self.options.max_read_bytes
        )
        if text is None:
            return
        pieces = chunk_text(text)
        if not pieces:
            return

        sync_stats = self.store.sync_chunks(
            entity_id,
            [
                Chunk(
                    entity_id=entity_id,
                    chunk_index=piece.index,
                    text=piece.text,
                    start_char=piece.start_char,
                    end_char=piece.end_char,
                    start_line=piece.start_line,
                    end_line=piece.end_line,
                )
                for piece in pieces
            ],
        )
        report.chunks_added += sync_stats.get("added", 0)
        report.chunks_updated += sync_stats.get("updated", 0)
        report.chunks_removed += sync_stats.get("removed", 0)
        self.store.set_file_hash(
            entity_id,
            size_bytes=info.st_size,
            mtime=info.st_mtime,
            quick_hash=quick or None,
            content_hash=digest,
        )
        self.store.set_file_metadata(
            FileMetadata(
                entity_id=entity_id,
                size_bytes=info.st_size,
                ext=suffix,
                created_at=info.st_ctime,
                modified_at=info.st_mtime,
                accessed_at=info.st_atime,
                content_hash=digest,
                index_status="content",
                access_status="ok",
                extraction_status="ok",
                last_scanned=time.time(),
                last_indexed=time.time(),
            )
        )
        report.content_count += 1

    # -- graph writes ------------------------------------------------------

    def _ensure_directory(self, path: Path, parent_id: Optional[str]) -> str:
        entity_id = identity.file_entity_id(path)
        entity = Entity(
            entity_id=entity_id,
            entity_type="directory",
            name=path.name or str(path),
            parent_id=parent_id,
            canonical_path=identity.canonical_path(path),
            path_hash=identity.path_hash(path),
            properties={"display_path": identity.display_path(path)},
        )
        self.store.upsert_entity(entity)

        try:
            info = os.stat(path)
        except OSError:
            info = None
        self.store.set_file_metadata(
            FileMetadata(
                entity_id=entity_id,
                size_bytes=None,
                ext="",
                created_at=info.st_ctime if info else None,
                modified_at=info.st_mtime if info else None,
                accessed_at=info.st_atime if info else None,
                index_status="metadata",
                access_status="ok",
                extraction_status="none",
                last_scanned=time.time(),
            )
        )
        return entity_id

    def _upsert_file(
        self,
        path: Path,
        parent_id: str,
        info: os.stat_result,
        *,
        index_status: str,
        access_status: str,
        extraction_status: str,
    ) -> str:
        entity_id = identity.file_entity_id(path)
        entity = Entity(
            entity_id=entity_id,
            entity_type="file",
            name=path.name,
            parent_id=parent_id,
            canonical_path=identity.canonical_path(path),
            path_hash=identity.path_hash(path),
            properties={"display_path": identity.display_path(path)},
        )
        self.store.upsert_entity(entity)
        self.store.set_file_metadata(
            FileMetadata(
                entity_id=entity_id,
                size_bytes=info.st_size,
                ext=path.suffix.lower(),
                created_at=info.st_ctime,
                modified_at=info.st_mtime,
                accessed_at=info.st_atime,
                index_status=index_status,
                access_status=access_status,
                extraction_status=extraction_status,
                last_scanned=time.time(),
            )
        )
        return entity_id

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _unchanged(existing: Optional[FileMetadata], info: os.stat_result) -> bool:
        if existing is None:
            return False
        if existing.index_status not in ("metadata", "content", "embedded"):
            return False
        if existing.size_bytes != info.st_size:
            return False
        if existing.modified_at is None:
            return False
        return abs(existing.modified_at - info.st_mtime) < 1e-6

    def _is_excluded(self, path: Path, name: str, root: Path) -> bool:
        lowered = name.lower()
        if lowered in self.options.excluded_names:
            return True
        for pattern in self.options.excluded_globs:
            if fnmatch.fnmatchcase(lowered, pattern):
                return True
        # Fragment rules (``AppData``, ``Windows``, ...) apply to the path
        # *relative to the scan root*. An approved root may legitimately live
        # under one of those names (e.g. a test tree in %TEMP%).
        try:
            relative = os.path.normcase(str(path.relative_to(root)))
        except ValueError:
            relative = identity.canonical_path(path)
        return any(
            fragment and fragment in relative
            for fragment in self.options.excluded_fragments
        )

    @staticmethod
    def _is_reparse(entry: os.DirEntry) -> bool:
        try:
            if entry.is_symlink():
                return True
            info = entry.stat(follow_symlinks=False)
        except OSError:
            return False
        attributes = getattr(info, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        return bool(attributes & reparse_flag)

    def _mark_visited(self, path: Path) -> bool:
        try:
            info = os.stat(path, follow_symlinks=True)
        except OSError:
            return True
        inode = getattr(info, "st_ino", 0)
        key: object = (
            (getattr(info, "st_dev", 0), inode)
            if inode
            else identity.canonical_path(path)
        )
        if key in self._seen_dirs:
            return False
        self._seen_dirs.add(key)
        return True

    def _stop_reason(
        self,
        report: ScanReport,
        cancel_event: Optional[threading.Event],
    ) -> Optional[str]:
        if cancel_event is not None and cancel_event.is_set():
            return "cancelled"
        if (time.monotonic() - self._start) >= self.options.max_seconds:
            return "timeout"
        if report.files_seen >= self.options.max_files:
            return "max_files"
        if self.options.max_rss_mb and _rss_mb() >= self.options.max_rss_mb:
            return "max_rss"
        return None

    def _checkpoint(self, current: Path, report: ScanReport) -> None:
        payload = {
            "root": str(self._active_root or ""),
            "path": str(current),
            "files_seen": report.files_seen,
            "dirs_seen": report.dirs_seen,
            "updated_at": time.time(),
        }
        self.store.set_index_state("scan_cursor", json.dumps(payload))
        self.store.set_index_state("scan_heartbeat", str(time.time()))

    def _record_error(
        self,
        report: ScanReport,
        path: Path,
        error_type: str,
        message: str,
        *,
        count_error: bool = True,
    ) -> None:
        if count_error:
            report.error_count += 1
        try:
            self.store.record_scan_error(
                self._scan_id,
                path=str(path),
                error_type=error_type,
                message=message,
                root=str(self._active_root or ""),
            )
        except Exception:  # pragma: no cover - diagnostics must not abort a scan
            pass

    def _acquire_scan_lock(self, scan_id: str) -> None:
        running = self.store.get_index_state("scan_running")
        heartbeat_raw = self.store.get_index_state("scan_heartbeat", "0") or "0"
        try:
            heartbeat = float(heartbeat_raw)
        except ValueError:
            heartbeat = 0.0
        stale_after = max(60.0, self.options.max_seconds * 2)
        if running == "1" and (time.time() - heartbeat) < stale_after:
            raise ScanInProgressError(
                f"another scan is running (scan_id={scan_id})"
            )
        self.store.set_index_state("scan_running", "1")
        self.store.set_index_state("scan_heartbeat", str(time.time()))

    def _release_scan_lock(self) -> None:
        try:
            self.store.set_index_state("scan_running", "0")
            self.store.set_index_state("scan_heartbeat", str(time.time()))
        except Exception:  # pragma: no cover - closing anyway
            pass


def _read_text(
    path: Path, max_bytes: int
) -> tuple[Optional[str], Optional[str], bool]:
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError:
        return None, None, False

    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    if not data:
        return "", hashlib.sha256(b"").hexdigest(), truncated
    if b"\x00" in data[:4096]:
        return None, None, truncated

    digest = hashlib.sha256(data).hexdigest()
    for encoding in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(encoding), digest, truncated
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace"), digest, truncated


__all__ = [
    "TEXT_EXTENSIONS",
    "DEFAULT_EXCLUDED_NAMES",
    "ScanOptions",
    "ScanReport",
    "Scanner",
]
