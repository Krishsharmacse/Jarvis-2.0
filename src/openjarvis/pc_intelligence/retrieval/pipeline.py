"""Graph-aware retrieval pipeline.

The pipeline is the only entry point retrieval tools should use. It:

1. understands the query (path, extension, symbol, project hints),
2. resolves candidate entities from the graph *before* searching,
3. runs hybrid retrieval (FTS + optional vectors + graph proximity),
4. expands the best hits over dependency/containment edges,
5. checks the read policy for every result, and
6. returns grounded evidence with path, excerpt, score and relationships.

It never walks the filesystem. Live checks belong to the scanner or to the
individual tools, not to query answering.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

from openjarvis.pc_intelligence.config import RetrievalConfig
from openjarvis.pc_intelligence.security.policy import Decision, Operation, PCPolicy

from .hybrid import HybridHit, HybridSearch
from .query_understanding import QueryHints, understand_query

logger = logging.getLogger(__name__)

_EXPANSION_TYPES = (
    "IMPORTS",
    "CALLS",
    "DEPENDS_ON",
    "REFERENCES",
    "CONTAINS",
    "BELONGS_TO",
)

_RELATION_LABELS = {
    "IMPORTS": "imports",
    "CALLS": "calls",
    "DEPENDS_ON": "depends on",
    "REFERENCES": "references",
    "CONTAINS": "contains",
    "BELONGS_TO": "belongs to",
}


@dataclass(slots=True)
class RelationshipEvidence:
    relation: str
    direction: str
    entity_id: str
    name: str
    path: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "relation": self.relation,
            "direction": self.direction,
            "entity_id": self.entity_id,
            "name": self.name,
            "path": self.path,
        }


@dataclass(slots=True)
class Evidence:
    entity_id: str
    name: str
    entity_type: str
    path: Optional[str]
    excerpt: str
    score: float
    methods: tuple[str, ...] = ()
    relationships: List[RelationshipEvidence] = field(default_factory=list)
    depth: int = 0

    def as_dict(self) -> dict:
        return {
            "entity_id": self.entity_id,
            "name": self.name,
            "entity_type": self.entity_type,
            "path": self.path,
            "excerpt": self.excerpt,
            "score": self.score,
            "methods": list(self.methods),
            "relationships": [rel.as_dict() for rel in self.relationships],
            "depth": self.depth,
        }


@dataclass(slots=True)
class PipelineResult:
    query: str
    hints: QueryHints
    evidence: List[Evidence] = field(default_factory=list)
    methods: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    denied: List[dict] = field(default_factory=list)
    truncated: bool = False

    def as_dict(self) -> dict:
        return {
            "query": self.query,
            "hints": self.hints.as_dict(),
            "evidence": [item.as_dict() for item in self.evidence],
            "methods": list(self.methods),
            "warnings": list(self.warnings),
            "denied": list(self.denied),
            "truncated": self.truncated,
        }


class RetrievalPipeline:
    """Deterministic retrieval over the knowledge graph."""

    def __init__(
        self,
        store,
        *,
        policy: Optional[PCPolicy] = None,
        hybrid: Optional[HybridSearch] = None,
        config: Optional[RetrievalConfig] = None,
        embedder=None,
        index=None,
    ) -> None:
        self.store = store
        self.policy = policy
        self.config = config or RetrievalConfig()
        self.hybrid = hybrid or HybridSearch(
            store, embedder=embedder, index=index, config=self.config
        )

    # -- public API --------------------------------------------------------

    def search(
        self,
        query: str,
        *,
        limit: Optional[int] = None,
        expand_graph: bool = True,
        known_projects: Iterable[str] = (),
    ) -> PipelineResult:
        hints = understand_query(query, known_projects=known_projects)
        if not hints.normalized:
            return PipelineResult(query=query, hints=hints)

        warnings: List[str] = []
        requested = limit
        limit = max(
            1,
            min(
                limit or self.config.max_results,
                int(self.config.max_results),
                200,
            ),
        )
        if requested is not None and requested > limit:
            warnings.append(
                f"result limit capped at {limit} (requested {requested})"
            )

        seeds = self._resolve_seeds(hints)
        hybrid_result = self.hybrid.search(
            hints.normalized,
            limit=limit,
            expand_graph=expand_graph,
            seed_entities=[entity.entity_id for entity in seeds],
        )
        warnings.extend(hybrid_result.warnings)

        by_id: Dict[str, Evidence] = {}
        for hit in hybrid_result.hits:
            by_id[hit.entity_id] = self._evidence_from_hit(hit)

        # A query that names a path or project should still answer when its
        # text is not in any chunk (e.g. an empty config file).
        for entity in seeds:
            if entity.entity_id in by_id:
                continue
            by_id[entity.entity_id] = self._evidence_from_entity(entity)

        evidence = self._filter_and_enrich(
            list(by_id.values()), limit=limit, expand_graph=expand_graph
        )

        denied = self._denied
        methods = set(hybrid_result.methods)
        if expand_graph and any(item.relationships for item in evidence):
            methods.add("graph")
        if seeds:
            methods.add("entity")

        total_chars = 0
        budget = max(1000, int(self.config.max_context_chars))
        for item in evidence:
            if total_chars + len(item.excerpt) > budget:
                item.excerpt = item.excerpt[: max(0, budget - total_chars)]
            total_chars += len(item.excerpt)

        truncated = hybrid_result.truncated or len(evidence) > limit
        return PipelineResult(
            query=query,
            hints=hints,
            evidence=evidence[:limit],
            methods=tuple(sorted(methods)),
            warnings=tuple(warnings),
            denied=denied,
            truncated=truncated,
        )

    # -- seeding -----------------------------------------------------------

    def _resolve_seeds(self, hints: QueryHints) -> List:
        seeds: List = []
        seen: Set[str] = set()

        def add(entity) -> None:
            if entity is not None and entity.entity_id not in seen:
                seen.add(entity.entity_id)
                seeds.append(entity)

        if hints.path_like:
            try:
                add(self.store.get_entity_by_path(hints.path_like))
            except Exception:  # noqa: BLE001 - a bad path is just a miss
                pass
            name = hints.path_like.replace("\\", "/").rstrip("/").split("/")[-1]
            if name:
                for entity in self.store.find_entities(name_contains=name, limit=5):
                    add(entity)

        for term in hints.project_terms:
            for entity in self.store.find_entities(
                name_contains=term, entity_type="project", limit=5
            ):
                add(entity)
            for entity in self.store.find_entities(name_contains=term, limit=5):
                add(entity)

        return seeds

    # -- evidence ----------------------------------------------------------

    def _evidence_from_hit(self, hit: HybridHit) -> Evidence:
        entity = self.store.get_entity(hit.entity_id)
        return Evidence(
            entity_id=hit.entity_id,
            name=hit.name,
            entity_type=entity.entity_type if entity else "file",
            path=hit.path,
            excerpt=(hit.snippet or "").strip(),
            score=float(hit.score),
            methods=hit.methods,
        )

    def _evidence_from_entity(self, entity) -> Evidence:
        excerpt = ""
        try:
            chunks = self.store.get_chunks(entity.entity_id, limit=1)
        except Exception:  # noqa: BLE001 - evidence is best-effort
            chunks = []
        if chunks:
            excerpt = (chunks[0].text or "").strip()[:400]
        return Evidence(
            entity_id=entity.entity_id,
            name=entity.name,
            entity_type=entity.entity_type,
            path=entity.display_path,
            excerpt=excerpt,
            score=0.0,
            methods=("entity",),
        )

    # -- policy + graph ----------------------------------------------------

    def _filter_and_enrich(
        self,
        evidence: List[Evidence],
        *,
        limit: int,
        expand_graph: bool,
    ) -> List[Evidence]:
        self._denied = []
        allowed: List[Evidence] = []
        for item in evidence:
            if not self._authorize(item):
                continue
            allowed.append(item)

        allowed.sort(key=lambda item: item.score, reverse=True)
        allowed = allowed[: max(limit * 2, limit)]

        if expand_graph:
            for item in allowed:
                item.relationships = self._relationships(item.entity_id)
        return allowed

    def _authorize(self, item: Evidence) -> bool:
        if self.policy is None or not item.path:
            return True
        try:
            decision = self.policy.authorize(
                Operation.READ, item.path, source="pipeline"
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            self._denied.append(
                {"path": item.path, "reason": f"policy error: {exc}"}
            )
            return False
        if not isinstance(decision, Decision) or not decision.allowed:
            reason = getattr(decision, "reason", "denied")
            self._denied.append({"path": item.path, "reason": reason})
            return False
        return True

    def _relationships(self, entity_id: str) -> List[RelationshipEvidence]:
        try:
            result = self.store.traverse_graph(
                entity_id,
                max_depth=1,
                relation_types=_EXPANSION_TYPES,
                direction="both",
                limit=10,
            )
        except Exception:  # noqa: BLE001 - graph expansion is optional
            return []

        by_id = {entity.entity_id: entity for entity in result.entities}
        relationships: List[RelationshipEvidence] = []
        seen: Set[tuple] = set()
        for relation in result.relationships:
            if relation.source_id == entity_id:
                other_id, direction = relation.target_id, "out"
            elif relation.target_id == entity_id:
                other_id, direction = relation.source_id, "in"
            else:
                continue
            key = (relation.relation_type, direction, other_id)
            if key in seen:
                continue
            seen.add(key)
            other = by_id.get(other_id)
            relationships.append(
                RelationshipEvidence(
                    relation=_RELATION_LABELS.get(
                        relation.relation_type, relation.relation_type.lower()
                    ),
                    direction=direction,
                    entity_id=other_id,
                    name=other.name if other else other_id,
                    path=other.display_path if other else None,
                )
            )
        return relationships


__all__ = [
    "Evidence",
    "PipelineResult",
    "RelationshipEvidence",
    "RetrievalPipeline",
]
