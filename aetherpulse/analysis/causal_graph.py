"""Causal Attack Graph — live in-memory graph for attribution and blast radius.

Nodes are stable Entity IDs from ``core.schema``.
Edges are typed causal relations (SPAWNED, CONNECTED_TO, ...).

Capabilities
------------
* Patient Zero: walk parents / reverse SPAWNED edges to the earliest
  high-confidence entry process of a suspicious subgraph.
* Blast Radius: BFS/DFS from a seed node over time-bounded edges to
  collect all processes, files, sockets and users touched by a campaign.
* Storyline: ordered sequence of edges + events for ``story.py``.
* Bounded memory: TTL + max nodes/edges with eviction of cold nodes.

This module is deliberately pure and testable; the engine feeds it
Events and reads graph views for correlation and response.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from ..core.schema import EdgeKind, EntityKind, EntityRef, Event


@dataclass(slots=True)
class GraphNode:
    id: str
    kind: str
    label: str
    first_seen: float
    last_seen: float
    count: int = 1
    score: float = 0.0          # accumulated suspicion
    attrs: dict[str, Any] = field(default_factory=dict)

    def touch(self, ts: float, score_delta: float = 0.0) -> None:
        self.last_seen = max(self.last_seen, ts)
        self.count += 1
        self.score = min(100.0, self.score + score_delta)


@dataclass(slots=True)
class GraphEdge:
    src: str
    dst: str
    kind: str
    first_seen: float
    last_seen: float
    count: int = 1
    event_ids: list[str] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)

    def touch(self, ts: float, event_id: str = "") -> None:
        self.last_seen = max(self.last_seen, ts)
        self.count += 1
        if event_id and len(self.event_ids) < 32:
            self.event_ids.append(event_id)


@dataclass(slots=True)
class BlastRadius:
    seed: str
    processes: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    sockets: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    containers: list[str] = field(default_factory=list)
    edge_count: int = 0
    depth: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "processes": self.processes[:200],
            "files": self.files[:200],
            "sockets": self.sockets[:100],
            "users": self.users[:50],
            "containers": self.containers[:50],
            "edge_count": self.edge_count,
            "depth": self.depth,
        }


@dataclass(slots=True)
class PatientZero:
    entity_id: str
    label: str
    first_seen: float
    path: list[str] = field(default_factory=list)   # entity ids root → seed
    confidence: float = 0.5

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "label": self.label,
            "first_seen": self.first_seen,
            "path": self.path,
            "confidence": self.confidence,
        }


class CausalGraph:
    """Bounded live causal graph."""

    def __init__(
        self,
        max_nodes: int = 12_000,
        max_edges: int = 40_000,
        ttl_seconds: float = 7_200.0,
    ):
        self.max_nodes = max_nodes
        self.max_edges = max_edges
        self.ttl = ttl_seconds
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[tuple[str, str, str], GraphEdge] = {}
        # adjacency for fast traversal
        self._out: dict[str, set[tuple[str, str]]] = defaultdict(set)  # src -> {(dst, kind)}
        self._in: dict[str, set[tuple[str, str]]] = defaultdict(set)   # dst -> {(src, kind)}
        self.events_ingested = 0

    # -- mutation ----------------------------------------------------------

    def upsert_node(
        self,
        entity_id: str,
        kind: str,
        label: str = "",
        ts: float | None = None,
        score_delta: float = 0.0,
        attrs: dict[str, Any] | None = None,
    ) -> GraphNode:
        ts = ts or time.time()
        node = self.nodes.get(entity_id)
        if node is None:
            node = GraphNode(
                id=entity_id,
                kind=kind,
                label=label or entity_id,
                first_seen=ts,
                last_seen=ts,
                score=score_delta,
                attrs=dict(attrs or {}),
            )
            self.nodes[entity_id] = node
            self._maybe_evict()
        else:
            node.touch(ts, score_delta)
            if label and (not node.label or node.label == entity_id):
                node.label = label
            if attrs:
                node.attrs.update(attrs)
        return node

    def add_edge(
        self,
        src: str,
        dst: str,
        kind: str | EdgeKind,
        ts: float | None = None,
        event_id: str = "",
        attrs: dict[str, Any] | None = None,
    ) -> GraphEdge | None:
        if not src or not dst or src == dst:
            return None
        ts = ts or time.time()
        kind_s = kind.value if isinstance(kind, EdgeKind) else str(kind)
        key = (src, dst, kind_s)
        edge = self.edges.get(key)
        if edge is None:
            edge = GraphEdge(
                src=src, dst=dst, kind=kind_s,
                first_seen=ts, last_seen=ts,
                attrs=dict(attrs or {}),
            )
            if event_id:
                edge.event_ids.append(event_id)
            self.edges[key] = edge
            self._out[src].add((dst, kind_s))
            self._in[dst].add((src, kind_s))
            self._maybe_evict_edges()
        else:
            edge.touch(ts, event_id)
            if attrs:
                edge.attrs.update(attrs)
        return edge

    def ingest_event(self, event: Event) -> None:
        """Map one canonical Event into nodes + causal edges."""
        self.events_ingested += 1
        ts = event.ts
        score = 0.0
        if event.severity.value == "critical":
            score = 25.0
        elif event.severity.value == "high":
            score = 12.0
        elif event.severity.value == "medium":
            score = 4.0

        refs_by_role: dict[str, list[EntityRef]] = defaultdict(list)
        for ref in event.entity_refs:
            refs_by_role[ref.role or "other"].append(ref)
            self.upsert_node(
                ref.id,
                ref.kind.value if hasattr(ref.kind, "value") else str(ref.kind),
                label=ref.label,
                ts=ts,
                score_delta=score * 0.3,
                attrs=ref.attrs,
            )

        actors = refs_by_role.get("actor") or refs_by_role.get("process") or []
        parents = refs_by_role.get("parent") or []
        targets = refs_by_role.get("target") or []
        flows = refs_by_role.get("flow") or []
        creds = refs_by_role.get("cred") or []
        runtimes = refs_by_role.get("runtime") or []

        actor_id = actors[0].id if actors else None

        # Parent → child spawn
        if parents and actor_id:
            self.add_edge(parents[0].id, actor_id, EdgeKind.SPAWNED, ts, event.id)

        # Process → file
        if actor_id and targets:
            kind = EdgeKind.OPENED
            if "write" in event.action or "unlink" in event.action:
                kind = EdgeKind.WRITTEN
            if "exec" in event.action:
                kind = EdgeKind.EXECUTED
            self.add_edge(actor_id, targets[0].id, kind, ts, event.id)

        # Process → network
        if actor_id and flows:
            self.add_edge(actor_id, flows[0].id, EdgeKind.CONNECTED_TO, ts, event.id)

        # Process → user
        if actor_id and creds:
            self.add_edge(actor_id, creds[0].id, EdgeKind.AUTHENTICATED_AS, ts, event.id)

        # Container containment
        if actor_id and runtimes:
            self.add_edge(actor_id, runtimes[0].id, EdgeKind.CONTAINED_IN, ts, event.id)

        # Ptrace / injection
        if "ptrace" in event.action and actor_id:
            # best-effort: look for another process ref
            for ref in event.entity_refs:
                if ref.kind == EntityKind.PROCESS and ref.id != actor_id:
                    self.add_edge(actor_id, ref.id, EdgeKind.INJECTED_INTO, ts, event.id)
                    break

    # -- queries -----------------------------------------------------------

    def patient_zero(self, seed_id: str, max_depth: int = 16) -> PatientZero | None:
        """Walk reverse SPAWNED edges to the earliest process ancestor."""
        if seed_id not in self.nodes:
            return None
        path = [seed_id]
        current = seed_id
        seen = {seed_id}
        for _ in range(max_depth):
            parents = [
                src for (src, kind) in self._in.get(current, set())
                if kind == EdgeKind.SPAWNED.value and src not in seen
            ]
            if not parents:
                break
            # pick earliest first_seen parent
            parents.sort(key=lambda p: self.nodes[p].first_seen if p in self.nodes else 0)
            current = parents[0]
            seen.add(current)
            path.append(current)
        path.reverse()
        root = path[0]
        node = self.nodes.get(root)
        return PatientZero(
            entity_id=root,
            label=node.label if node else root,
            first_seen=node.first_seen if node else 0.0,
            path=path,
            confidence=0.7 if len(path) > 1 else 0.45,
        )

    def blast_radius(
        self,
        seed_id: str,
        max_depth: int = 8,
        since: float | None = None,
    ) -> BlastRadius:
        """Forward expansion from seed over recent edges."""
        result = BlastRadius(seed=seed_id)
        if seed_id not in self.nodes:
            return result
        since = since or (time.time() - self.ttl)
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(seed_id, 0)])
        while queue:
            node_id, depth = queue.popleft()
            if node_id in visited or depth > max_depth:
                continue
            visited.add(node_id)
            node = self.nodes.get(node_id)
            if not node:
                continue
            if node.kind == EntityKind.PROCESS.value:
                result.processes.append(node_id)
            elif node.kind == EntityKind.FILE.value:
                result.files.append(node_id)
            elif node.kind == EntityKind.SOCKET.value:
                result.sockets.append(node_id)
            elif node.kind == EntityKind.USER.value:
                result.users.append(node_id)
            elif node.kind == EntityKind.CONTAINER.value:
                result.containers.append(node_id)
            result.depth = max(result.depth, depth)
            for dst, kind in self._out.get(node_id, set()):
                edge = self.edges.get((node_id, dst, kind))
                if edge and edge.last_seen >= since:
                    result.edge_count += 1
                    if dst not in visited:
                        queue.append((dst, depth + 1))
        return result

    def top_suspicious(self, limit: int = 20) -> list[GraphNode]:
        nodes = sorted(self.nodes.values(), key=lambda n: n.score, reverse=True)
        return [n for n in nodes if n.score > 0][:limit]

    def stats(self) -> dict[str, Any]:
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "events_ingested": self.events_ingested,
            "max_nodes": self.max_nodes,
            "max_edges": self.max_edges,
            "ttl_seconds": self.ttl,
        }

    # -- eviction ----------------------------------------------------------

    def _maybe_evict(self) -> None:
        if len(self.nodes) <= self.max_nodes:
            return
        cutoff = time.time() - self.ttl
        cold = [nid for nid, n in self.nodes.items() if n.last_seen < cutoff]
        for nid in cold[: max(1, len(cold) // 2)]:
            self._drop_node(nid)
        if len(self.nodes) > self.max_nodes:
            oldest = sorted(self.nodes.values(), key=lambda n: n.last_seen)
            for n in oldest[: len(self.nodes) - self.max_nodes + 100]:
                self._drop_node(n.id)

    def _maybe_evict_edges(self) -> None:
        if len(self.edges) <= self.max_edges:
            return
        cutoff = time.time() - self.ttl
        cold_keys = [k for k, e in self.edges.items() if e.last_seen < cutoff]
        for k in cold_keys[: max(1, len(cold_keys) // 2)]:
            self._drop_edge(k)

    def _drop_node(self, nid: str) -> None:
        self.nodes.pop(nid, None)
        for dst, kind in list(self._out.get(nid, set())):
            self._drop_edge((nid, dst, kind))
        for src, kind in list(self._in.get(nid, set())):
            self._drop_edge((src, nid, kind))
        self._out.pop(nid, None)
        self._in.pop(nid, None)

    def _drop_edge(self, key: tuple[str, str, str]) -> None:
        edge = self.edges.pop(key, None)
        if not edge:
            return
        self._out.get(edge.src, set()).discard((edge.dst, edge.kind))
        self._in.get(edge.dst, set()).discard((edge.src, edge.kind))
