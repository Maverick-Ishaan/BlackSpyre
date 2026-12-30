"""Bounded in-memory typed causal graph with TTL eviction, pinning seam, and rebuild."""

import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from blackspyre.domain.graph import EdgeType, GraphEdge, GraphNode
from blackspyre.domain.origins import OriginMode
from blackspyre.ports.repositories import GraphRepository


@dataclass(frozen=True)
class GraphMetricsSnapshot:
    nodes_created: int
    edges_created: int
    dedup_operations: int
    evictions: int
    rebuild_duration_ms: float
    hot_node_count: int
    hot_edge_count: int


@dataclass(frozen=True)
class SubgraphResult:
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    truncated: bool


class CausalGraphStore:
    """Thread-safe bounded hot graph backed by a GraphRepository abstraction.

    Hot-graph TTL/capacity eviction NEVER deletes persisted forensic evidence.
    """

    def __init__(
        self,
        repo: GraphRepository | None = None,
        *,
        max_nodes: int = 50_000,
        max_edges: int = 100_000,
        ttl_seconds: int = 3600,
    ) -> None:
        self._repo = repo
        self._max_nodes = max(1, max_nodes)
        self._max_edges = max(1, max_edges)
        self._ttl_seconds = max(1, ttl_seconds)
        self._lock = threading.RLock()

        self._nodes: dict[str, GraphNode] = {}
        self._edges: dict[str, GraphEdge] = {}
        self._outgoing: dict[str, set[str]] = {}
        self._incoming: dict[str, set[str]] = {}
        # Seam reserved for M6 incident subgraph pinning.
        self._pinned_nodes: set[str] = set()
        self._pinned_edges: set[str] = set()

        self._nodes_created = 0
        self._edges_created = 0
        self._dedup_ops = 0
        self._evictions = 0
        self._rebuild_ms = 0.0

    def upsert_node(self, node: GraphNode, *, persist: bool = True) -> GraphNode:
        with self._lock:
            existing = self._nodes.get(node.entity_id)
            if existing is None:
                merged = node
                self._nodes_created += 1
            else:
                self._dedup_ops += 1
                merged_ev = tuple(sorted({*existing.evidence_event_ids, *node.evidence_event_ids}))
                merged = existing.model_copy(
                    update={
                        "first_seen_utc": min(existing.first_seen_utc, node.first_seen_utc),
                        "last_seen_utc": max(existing.last_seen_utc, node.last_seen_utc),
                        "attributes": {**existing.attributes, **node.attributes},
                        "evidence_event_ids": merged_ev,
                    }
                )
            self._nodes[merged.entity_id] = merged
        if persist and self._repo is not None:
            self._repo.upsert_nodes([merged.model_dump(mode="json")])
        return merged

    def upsert_edge(self, edge: GraphEdge, *, persist: bool = True) -> GraphEdge:
        with self._lock:
            existing = self._edges.get(edge.edge_id)
            if existing is None:
                merged = edge
                self._edges_created += 1
            else:
                self._dedup_ops += 1
                merged_ev = tuple(sorted({*existing.evidence_event_ids, *edge.evidence_event_ids}))
                merged = existing.model_copy(
                    update={
                        "first_seen_utc": min(existing.first_seen_utc, edge.first_seen_utc),
                        "last_seen_utc": max(existing.last_seen_utc, edge.last_seen_utc),
                        "evidence_event_ids": merged_ev,
                    }
                )
            self._edges[merged.edge_id] = merged
            self._outgoing.setdefault(merged.src_id, set()).add(merged.edge_id)
            self._incoming.setdefault(merged.dst_id, set()).add(merged.edge_id)
        if persist and self._repo is not None:
            self._repo.upsert_edges([merged.model_dump(mode="json")])
        return merged

    def mark_pinned(self, node_ids: set[str], edge_ids: set[str]) -> None:
        """Reserved M6 pinning seam preventing eviction of pinned subgraph items."""
        with self._lock:
            self._pinned_nodes.update(node_ids)
            self._pinned_edges.update(edge_ids)

    def evict(self, *, as_of_utc: datetime) -> int:
        """Evict expired/excess hot-graph items without deleting persisted evidence."""
        cutoff = as_of_utc.astimezone(UTC) - timedelta(seconds=self._ttl_seconds)
        evicted = 0
        with self._lock:
            expired_edges = [
                eid
                for eid, e in self._edges.items()
                if e.last_seen_utc < cutoff and eid not in self._pinned_edges
            ]
            for eid in expired_edges:
                self._remove_edge_locked(eid)
                evicted += 1

            expired_nodes = [
                nid
                for nid, n in self._nodes.items()
                if n.last_seen_utc < cutoff
                and nid not in self._pinned_nodes
                and not self._outgoing.get(nid)
                and not self._incoming.get(nid)
            ]
            for nid in expired_nodes:
                self._nodes.pop(nid, None)
                self._outgoing.pop(nid, None)
                self._incoming.pop(nid, None)
                evicted += 1

            if len(self._edges) > self._max_edges:
                candidates = sorted(
                    (e for e in self._edges.values() if e.edge_id not in self._pinned_edges),
                    key=lambda x: (x.last_seen_utc, x.edge_id),
                )
                for edge in candidates[: len(self._edges) - self._max_edges]:
                    self._remove_edge_locked(edge.edge_id)
                    evicted += 1

            if len(self._nodes) > self._max_nodes:
                node_cands = sorted(
                    (
                        n
                        for n in self._nodes.values()
                        if n.entity_id not in self._pinned_nodes
                        and not self._outgoing.get(n.entity_id)
                        and not self._incoming.get(n.entity_id)
                    ),
                    key=lambda x: (x.last_seen_utc, x.entity_id),
                )
                for node in node_cands[: len(self._nodes) - self._max_nodes]:
                    self._nodes.pop(node.entity_id, None)
                    evicted += 1

            self._evictions += evicted
        return evicted

    def _remove_edge_locked(self, edge_id: str) -> None:
        edge = self._edges.pop(edge_id, None)
        if edge is None:
            return
        if edge.src_id in self._outgoing:
            self._outgoing[edge.src_id].discard(edge_id)
        if edge.dst_id in self._incoming:
            self._incoming[edge.dst_id].discard(edge_id)

    def reconstruct_from_repository(self) -> None:
        """Deterministically rebuild hot graph from persisted GraphRepository rows."""
        if self._repo is None:
            raise RuntimeError("No GraphRepository configured for reconstruction.")
        t0 = time.perf_counter()
        raw_nodes = self._repo.load_all_nodes()
        raw_edges = self._repo.load_all_edges()
        with self._lock:
            self._nodes.clear()
            self._edges.clear()
            self._outgoing.clear()
            self._incoming.clear()
            for item in raw_nodes:
                node = GraphNode.model_validate(item)
                self._nodes[node.entity_id] = node
            for item in raw_edges:
                edge = GraphEdge.model_validate(item)
                self._edges[edge.edge_id] = edge
                self._outgoing.setdefault(edge.src_id, set()).add(edge.edge_id)
                self._incoming.setdefault(edge.dst_id, set()).add(edge.edge_id)
            self._rebuild_ms = round((time.perf_counter() - t0) * 1000.0, 4)

    def get_node(self, entity_id: str) -> GraphNode | None:
        with self._lock:
            return self._nodes.get(entity_id)

    def get_edge(self, edge_id: str) -> GraphEdge | None:
        with self._lock:
            return self._edges.get(edge_id)

    def outgoing_edges(
        self, entity_id: str, *, origin_mode: OriginMode | None = None
    ) -> list[GraphEdge]:
        with self._lock:
            edges = [
                self._edges[eid]
                for eid in self._outgoing.get(entity_id, set())
                if eid in self._edges
            ]
            if origin_mode is not None:
                edges = [e for e in edges if e.origin_mode == origin_mode]
            return sorted(edges, key=lambda e: (e.first_seen_utc, e.edge_id))

    def incoming_edges(
        self, entity_id: str, *, origin_mode: OriginMode | None = None
    ) -> list[GraphEdge]:
        with self._lock:
            edges = [
                self._edges[eid]
                for eid in self._incoming.get(entity_id, set())
                if eid in self._edges
            ]
            if origin_mode is not None:
                edges = [e for e in edges if e.origin_mode == origin_mode]
            return sorted(edges, key=lambda e: (e.first_seen_utc, e.edge_id))

    def neighbors(
        self,
        entity_id: str,
        *,
        max_depth: int = 2,
        max_nodes: int = 100,
        max_edges: int = 200,
        start_utc: datetime | None = None,
        end_utc: datetime | None = None,
        origin_mode: OriginMode | None = None,
    ) -> SubgraphResult:
        """Bounded, cycle-safe BFS neighborhood query."""
        with self._lock:
            if entity_id not in self._nodes:
                return SubgraphResult(nodes=(), edges=(), truncated=False)
            visited_nodes: dict[str, GraphNode] = {entity_id: self._nodes[entity_id]}
            visited_edges: dict[str, GraphEdge] = {}
            queue: deque[tuple[str, int]] = deque([(entity_id, 0)])
            truncated = False

            while queue:
                curr, depth = queue.popleft()
                if depth >= max_depth:
                    continue
                incident_ids = sorted(
                    self._outgoing.get(curr, set()) | self._incoming.get(curr, set())
                )
                for eid in incident_ids:
                    edge = self._edges.get(eid)
                    if edge is None:
                        continue
                    if origin_mode is not None and edge.origin_mode != origin_mode:
                        continue
                    if start_utc is not None and edge.last_seen_utc < start_utc:
                        continue
                    if end_utc is not None and edge.first_seen_utc > end_utc:
                        continue
                    if eid not in visited_edges:
                        if len(visited_edges) >= max_edges:
                            truncated = True
                            break
                        visited_edges[eid] = edge
                    other = edge.dst_id if edge.src_id == curr else edge.src_id
                    if other not in visited_nodes and other in self._nodes:
                        if len(visited_nodes) >= max_nodes:
                            truncated = True
                            break
                        visited_nodes[other] = self._nodes[other]
                        queue.append((other, depth + 1))
                if truncated:
                    break

            return SubgraphResult(
                nodes=tuple(sorted(visited_nodes.values(), key=lambda n: n.entity_id)),
                edges=tuple(sorted(visited_edges.values(), key=lambda e: e.edge_id)),
                truncated=truncated,
            )

    def shortest_path(
        self,
        src_id: str,
        dst_id: str,
        *,
        max_depth: int = 5,
        origin_mode: OriginMode | None = None,
    ) -> list[GraphEdge] | None:
        """Cycle-safe bounded BFS shortest path (undirected traversal across causal links)."""
        with self._lock:
            if src_id not in self._nodes or dst_id not in self._nodes:
                return None
            if src_id == dst_id:
                return []
            visited: set[str] = {src_id}
            queue: deque[tuple[str, list[GraphEdge]]] = deque([(src_id, [])])
            while queue:
                curr, path = queue.popleft()
                if len(path) >= max_depth:
                    continue
                incident = sorted(self._outgoing.get(curr, set()) | self._incoming.get(curr, set()))
                for eid in incident:
                    edge = self._edges.get(eid)
                    if edge is None:
                        continue
                    if origin_mode is not None and edge.origin_mode != origin_mode:
                        continue
                    nxt = edge.dst_id if edge.src_id == curr else edge.src_id
                    if nxt in visited:
                        continue
                    new_path = [*path, edge]
                    if nxt == dst_id:
                        return new_path
                    visited.add(nxt)
                    queue.append((nxt, new_path))
            return None

    def process_ancestors(
        self,
        process_id: str,
        *,
        max_depth: int = 6,
        origin_mode: OriginMode | None = None,
    ) -> set[str]:
        """Return bounded set of ancestor Process IDs connected via incoming SPAWNED edges."""
        ancestors: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(process_id, 0)])
        with self._lock:
            while queue:
                curr, depth = queue.popleft()
                if depth >= max_depth:
                    continue
                for eid in self._incoming.get(curr, set()):
                    edge = self._edges.get(eid)
                    if edge is None or edge.edge_type != EdgeType.SPAWNED:
                        continue
                    if origin_mode is not None and edge.origin_mode != origin_mode:
                        continue
                    if edge.src_id not in ancestors and edge.src_id != process_id:
                        ancestors.add(edge.src_id)
                        queue.append((edge.src_id, depth + 1))
        return ancestors

    def snapshot_signature(self) -> tuple[list[str], list[str]]:
        """Deterministic canonical ID signature for equality checks across rebuilds."""
        with self._lock:
            return (sorted(self._nodes.keys()), sorted(self._edges.keys()))

    def metrics_snapshot(self) -> GraphMetricsSnapshot:
        with self._lock:
            return GraphMetricsSnapshot(
                nodes_created=self._nodes_created,
                edges_created=self._edges_created,
                dedup_operations=self._dedup_ops,
                evictions=self._evictions,
                rebuild_duration_ms=self._rebuild_ms,
                hot_node_count=len(self._nodes),
                hot_edge_count=len(self._edges),
            )
