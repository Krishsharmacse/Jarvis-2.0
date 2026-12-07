"""Hybrid retrieval over FTS5, optional vectors, and graph proximity.

Ranking is Reciprocal Rank Fusion (the same formula used by the existing
``tools/storage/hybrid.py``) with multiplicative graph/freshness boosts.
Every hit is keyed by ``entity_id`` so one file cannot occupy several slots
because it has several chunks.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

from openjarvis.pc_intelligence.config import RetrievalConfig
from openjarvis.tools.storage._stubs import RetrievalResult
from openjarvis.tools.storage.hybrid import reciprocal_rank_fusion

from .vector_index import VectorIndex, search_index

logger = logging.getLogger(__name__)

_EXPANSION_TYPES = (
    "IMPORTS",
    "CALLS",
    "DEPENDS_ON",
    "REFERENCES",
    "CONTAINS",
)


@dataclass(slots=True)
class HybridHit:
    entity_id: str
    name: str
    path: Optional[str]
    snippet: str
    score: float
    methods: tuple[str, ...] = ()
    metadata: dict = field(default_factory=dict)


@dataclass(slots=True)
class HybridResult:
    hits: List[HybridHit] = field(default_factory=list)
    methods: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    stale_vectors: int = 0
    truncated: bool = False


class HybridSearch:
    def __init__(
        self,
        store,
        *,
        embedder=None,
        index: Optional[VectorIndex] = None,
        config: Optional[RetrievalConfig] = None,
    ) -> None:
        self.store = store
        self.embedder = embedder
        self.index = index
        self.config = config or RetrievalConfig()

    # -- individual retrievers --------------------------------------------

    def _fts_hits(self, query: str, limit: int) -> Dict[str, HybridHit]:
        hits: Dict[str, HybridHit] = {}
        for hit in self.store.search_fts(query, limit=limit):
            current = hits.get(hit.entity_id)
            if current is None or hit.rank > current.metadata.get("raw", 0.0):
                hits[hit.entity_id] = HybridHit(
                    entity_id=hit.entity_id,
                    name=hit.name,
                    path=hit.path,
                    snippet=hit.snippet,
                    score=hit.rank,
                    methods=("fts",),
                    metadata={"raw": hit.rank, "chunk_id": hit.chunk_id},
                )
        return hits

    def _semantic_hits(self, query: str, limit: int) -> Dict[str, HybridHit]:
        if (
            not self.config.semantic_enabled
            or self.embedder is None
            or self.index is None
            or self.index.size == 0
        ):
            return {}
        try:
            raw_hits, _stale = search_index(
                self.store, self.index, self.embedder, query, k=limit
            )
        except Exception as exc:  # noqa: BLE001 - semantic search is optional
            logger.warning("semantic retrieval failed: %s", exc)
            return {}

        hits: Dict[str, HybridHit] = {}
        for entity, chunk, score in raw_hits:
            if score < self.config.similarity_threshold:
                continue
            current = hits.get(entity.entity_id)
            if current is None or score > current.metadata.get("raw", 0.0):
                hits[entity.entity_id] = HybridHit(
                    entity_id=entity.entity_id,
                    name=entity.name,
                    path=entity.display_path,
                    snippet=(chunk.text or "")[:400],
                    score=score,
                    methods=("semantic",),
                    metadata={"raw": score, "chunk_id": chunk.id},
                )
        return hits

    # -- fusion ------------------------------------------------------------

    def search(
        self,
        query: str,
        *,
        limit: int = 20,
        expand_graph: bool = True,
        seed_entities: Optional[Iterable[str]] = None,
    ) -> HybridResult:
        query = (query or "").strip()
        if not query:
            return HybridResult()

        fetch_k = max(limit * 3, 30)
        warnings: List[str] = []
        methods: Set[str] = set()

        fts = self._fts_hits(query, fetch_k)
        semantic = self._semantic_hits(query, fetch_k)
        if fts:
            methods.add("fts")
        if semantic:
            methods.add("semantic")

        ranked_lists: List[List[RetrievalResult]] = []
        weights: List[float] = []
        if fts:
            ranked_lists.append(
                [
                    RetrievalResult(
                        content=hit.entity_id,
                        score=hit.score,
                        source="fts",
                        metadata={"entity_id": hit.entity_id},
                    )
                    for hit in sorted(
                        fts.values(), key=lambda h: h.score, reverse=True
                    )
                ]
            )
            weights.append(self.config.fts_weight)
        if semantic:
            ranked_lists.append(
                [
                    RetrievalResult(
                        content=hit.entity_id,
                        score=hit.score,
                        source="semantic",
                        metadata={"entity_id": hit.entity_id},
                    )
                    for hit in sorted(
                        semantic.values(), key=lambda h: h.score, reverse=True
                    )
                ]
            )
            weights.append(self.config.semantic_weight)

        if not ranked_lists:
            return HybridResult(warnings=tuple(warnings))

        fused = reciprocal_rank_fusion(
            ranked_lists, k=self.config.rrf_k, weights=weights
        )

        by_id = {**fts, **semantic}
        seeds = set(seed_entities or []) or {
            item.content for item in fused[:3]
        }
        proximity = self._graph_proximity(seeds) if expand_graph else {}
        if proximity:
            methods.add("graph")

        now = time.time()
        results: List[HybridHit] = []
        for item in fused[: max(1, limit) * 2]:
            entity_id = item.content
            base = by_id.get(entity_id)
            if base is None:
                continue
            boost = 1.0
            if entity_id in proximity:
                boost += self.config.graph_weight / (1 + proximity[entity_id])
            boost += self.config.freshness_weight * self._freshness(
                entity_id, now
            )
            result_methods = set(base.methods)
            if entity_id in proximity:
                result_methods.add("graph")
            results.append(
                HybridHit(
                    entity_id=entity_id,
                    name=base.name,
                    path=base.path,
                    snippet=base.snippet,
                    score=item.score * boost,
                    methods=tuple(sorted(result_methods)),
                    metadata=dict(base.metadata),
                )
            )

        results.sort(key=lambda hit: hit.score, reverse=True)
        truncated = len(results) > limit
        return HybridResult(
            hits=results[:limit],
            methods=tuple(sorted(methods)),
            warnings=tuple(warnings),
            stale_vectors=0,
            truncated=truncated,
        )

    # -- boosts ------------------------------------------------------------

    def _graph_proximity(self, seeds: Iterable[str]) -> Dict[str, int]:
        proximity: Dict[str, int] = {}
        for seed in seeds:
            try:
                result = self.store.traverse_graph(
                    seed,
                    max_depth=min(2, max(1, self.config.max_graph_depth)),
                    relation_types=_EXPANSION_TYPES,
                    direction="both",
                    limit=40,
                )
            except Exception:  # noqa: BLE001 - graph boost is best-effort
                continue
            for entity in result.entities:
                depth = result.depths.get(entity.entity_id, 1)
                if depth == 0:
                    continue
                if entity.entity_id not in proximity or depth < proximity[
                    entity.entity_id
                ]:
                    proximity[entity.entity_id] = depth
        return proximity

    def _freshness(self, entity_id: str, now: float) -> float:
        metadata = self.store.get_file_metadata(entity_id)
        if metadata is None or metadata.modified_at is None:
            return 0.0
        age_days = max(0.0, (now - metadata.modified_at) / 86_400)
        return max(0.0, 1.0 - age_days / 90.0)


__all__ = ["HybridHit", "HybridResult", "HybridSearch"]
