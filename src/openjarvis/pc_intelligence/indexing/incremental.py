"""Incremental indexing on top of the bounded scanner.

The scanner writes metadata, chunk diffs and content hashes. This layer adds:

* change detection with a quick hash before a full read,
* chunk-level reuse (``GraphStore.sync_chunks``),
* rename detection that moves embeddings instead of re-embedding,
* deletion reconciliation (only after a *complete* scan), and
* resume from the scanner's checkpoint plus optional periodic reconciliation.

It never deletes a user file. "Delete" always means "remove from the index".
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from ..graph.scanner import Scanner, ScanOptions, ScanReport
from ..retrieval.vector_index import index_chunks

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ReconcileReport:
    renamed: int = 0
    deleted: int = 0
    embeddings_reused: int = 0
    missing_ids: List[str] = field(default_factory=list)
    deferred: bool = False
    reason: str = ""

    def as_dict(self) -> dict:
        return {
            "renamed": self.renamed,
            "deleted": self.deleted,
            "embeddings_reused": self.embeddings_reused,
            "missing_ids": list(self.missing_ids),
            "deferred": self.deferred,
            "reason": self.reason,
        }


@dataclass(slots=True)
class IndexReport:
    scan: ScanReport
    reconcile: ReconcileReport
    embedded: int = 0
    resumed_from: str = ""

    def as_dict(self) -> dict:
        data = self.scan.as_dict()
        data["reconcile"] = self.reconcile.as_dict()
        data["embedded"] = self.embedded
        data["resumed_from"] = self.resumed_from
        return data


class Indexer:
    """Incremental indexer for one graph store."""

    def __init__(
        self,
        store,
        policy,
        config=None,
        *,
        scanner: Optional[Scanner] = None,
        embedder=None,
        index=None,
        roots: Optional[Iterable[str | Path]] = None,
        options: Optional[ScanOptions] = None,
    ) -> None:
        self.store = store
        self.policy = policy
        self.config = config
        self.embedder = embedder
        self.index = index
        if scanner is None:
            if config is not None:
                scanner = Scanner.from_config(store, policy, config)
            else:
                scanner = Scanner(
                    store, policy, options=options, roots=roots or []
                )
        self.scanner = scanner
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # -- configuration -----------------------------------------------------

    @property
    def reconcile_interval_seconds(self) -> float:
        minutes = 15
        if self.config is not None:
            minutes = getattr(
                self.config.indexing, "reconcile_interval_minutes", minutes
            )
        return max(60.0, float(minutes) * 60.0)

    # -- scanning ----------------------------------------------------------

    def scan(
        self,
        roots: Optional[Iterable[str | Path]] = None,
        *,
        resume: bool = False,
        scan_id: Optional[str] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> IndexReport:
        selected = [Path(root) for root in (roots or self.scanner.roots)]
        resumed_from = ""
        if resume:
            cursor = self._read_cursor()
            if cursor:
                resumed_from = cursor.get("root", "")
                if resumed_from:
                    resumed_path = Path(resumed_from)
                    if resumed_path not in selected:
                        selected.insert(0, resumed_path)

        scanned_at = time.time()
        report = self.scanner.scan(
            selected or None, cancel_event=cancel_event, scan_id=scan_id
        )

        if (
            report.stop_reason == "completed"
            and not report.truncated
            and not report.cancelled
        ):
            reconcile = self.reconcile(report.roots, scanned_at=scanned_at)
        else:
            reconcile = ReconcileReport(
                deferred=True,
                reason=f"scan stopped early ({report.stop_reason})",
            )

        embedded = 0
        if (
            self.embedder is not None
            and self.index is not None
            and self._embed_on_scan()
        ):
            stats = index_chunks(
                self.store,
                self.index,
                self.embedder,
                batch_size=self._embed_batch(),
            )
            embedded = stats.get("embedded", 0)

        return IndexReport(
            scan=report,
            reconcile=reconcile,
            embedded=embedded,
            resumed_from=resumed_from,
        )

    def _read_cursor(self) -> dict:
        raw = self.store.get_index_state("scan_cursor")
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except (TypeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _embed_on_scan(self) -> bool:
        if self.config is None:
            return True
        return bool(getattr(self.config.indexing, "embed_on_scan", True))

    def _embed_batch(self) -> int:
        if self.config is None:
            return 32
        return int(getattr(self.config.limits, "max_embed_batch", 32))

    # -- reconciliation ----------------------------------------------------

    def reconcile(
        self, roots: Sequence[str | Path], *, scanned_at: float
    ) -> ReconcileReport:
        report = ReconcileReport()
        for root in roots:
            candidates = self.store.missing_candidates(
                str(root), scanned_before=scanned_at
            )
            for entity in candidates:
                metadata = self.store.get_file_metadata(entity.entity_id)
                stored = self.store.get_file_hash(entity.entity_id)
                content_hash = (
                    metadata.content_hash if metadata else None
                ) or (stored["content_hash"] if stored else None)
                live = self._find_live_duplicate(entity.entity_id, content_hash)
                if live is None:
                    continue
                report.embeddings_reused += self._transfer_embeddings(
                    entity.entity_id, live.entity_id
                )
                self.store.delete_entity(entity.entity_id, cascade=True)
                report.renamed += 1

            missing = self.store.mark_missing(
                str(root), scanned_before=scanned_at
            )
            report.missing_ids.extend(missing)
            report.deleted += len(missing)

        self.store.set_index_state("last_reconcile", str(time.time()))
        return report

    def _find_live_duplicate(self, entity_id: str, content_hash: Optional[str]):
        if not content_hash:
            return None
        candidates = list(self.store.find_by_hash(content_hash, limit=10))
        candidates.extend(self.store.find_by_file_hash(content_hash, limit=10))
        seen: set[str] = set()
        for candidate in candidates:
            if candidate.entity_id == entity_id or candidate.entity_id in seen:
                continue
            seen.add(candidate.entity_id)
            metadata = self.store.get_file_metadata(candidate.entity_id)
            if metadata is not None and metadata.index_status == "missing":
                continue
            return candidate
        return None

    def _transfer_embeddings(self, old_id: str, new_id: str) -> int:
        """Point the new entity's identical chunks at the old vectors."""
        old_chunks = {
            chunk.content_hash: chunk
            for chunk in self.store.get_chunks(old_id, limit=10_000)
            if chunk.content_hash
        }
        if not old_chunks:
            return 0

        old_embeddings = {}
        for row in self.store.get_embeddings_for_entity(old_id):
            old_embeddings[(row["chunk_id"], row["model"])] = row

        reused = 0
        for new_chunk in self.store.get_chunks(new_id, limit=10_000):
            old_chunk = old_chunks.get(new_chunk.content_hash)
            if old_chunk is None:
                continue
            for (chunk_id, model), row in old_embeddings.items():
                if chunk_id != old_chunk.id:
                    continue
                if self.store.get_embedding_for_chunk(new_chunk.id, model):
                    continue
                self.store.reassign_embedding(
                    int(row["id"]), new_id, new_chunk.id
                )
                reused += 1
        return reused

    # -- periodic reconciliation -------------------------------------------

    def should_reconcile(self, now: Optional[float] = None) -> bool:
        last = self.store.get_index_state("last_reconcile")
        try:
            last_ts = float(last) if last else 0.0
        except (TypeError, ValueError):
            last_ts = 0.0
        return (now or time.time()) - last_ts >= self.reconcile_interval_seconds

    def start_periodic(self) -> None:
        """Start a daemon thread that runs an incremental scan on an interval."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def loop() -> None:
            while not self._stop.wait(self.reconcile_interval_seconds):
                try:
                    self.scan()
                except Exception as exc:  # noqa: BLE001 - keep the timer alive
                    logger.warning("periodic reconciliation failed: %s", exc)

        self._thread = threading.Thread(
            target=loop, name="pc-reconciler", daemon=True
        )
        self._thread.start()

    def stop_periodic(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._thread = None


__all__ = ["Indexer", "IndexReport", "ReconcileReport"]
