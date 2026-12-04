"""The behavioural graph and the sequence miner.

Most detection engines look at one event at a time. The interesting
question is never "did this single command look bad?" but "does this
*chain* of events make sense?". A shell that downloads a file, makes it
executable and runs it is three harmless-looking steps; together they
are an intrusion. A web server that spawns a shell is one event that
changes the meaning of every event that came before it.

This module keeps a live graph of the host:

* **nodes** - processes, files, network peers, users, containers;
* **edges** - "spawned", "connected to", "wrote", "authenticated as".

On top of the graph, a **sequence miner** learns the n-grams that the
host normally produces (``sshd -> bash -> ls``) and flags the ones that
have never been seen before. A Markov chain over the same transitions
gives a probability for every chain, which is what turns "unusual" into
"practically impossible".

The design keeps the footprint small: the graph is bounded, edges are
capped, and the n-gram table is a fixed-size dictionary with a decay
window, so the memory cost does not grow with the uptime of the host.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Alert, Severity, Signal, Stage, now
from .rules import Rule, RuleContext

# --------------------------------------------------------------------------
# graph
# --------------------------------------------------------------------------
#: The kinds of node the graph knows about.
NODE_PROCESS = "process"
NODE_FILE = "file"
NODE_NET = "net"
NODE_USER = "user"
NODE_CONTAINER = "container"

#: The kinds of edge the graph knows about.
EDGE_SPAWNED = "spawned"
EDGE_CONNECTED = "connected"
EDGE_WROTE = "wrote"
EDGE_AUTH = "authenticated"
EDGE_CONTAINED = "contained"

#: How the graph grows before the oldest nodes are evicted.
DEFAULT_MAX_NODES = 4000
DEFAULT_MAX_EDGES = 12000
DEFAULT_TTL = 3600.0


@dataclass(slots=True)
class GraphNode:
    """One entity in the behavioural graph."""

    id: str
    kind: str
    label: str
    first_seen: float
    last_seen: float
    count: int = 1
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "count": self.count,
            "attrs": dict(self.attrs),
        }


@dataclass(slots=True)
class GraphEdge:
    """A relationship between two nodes."""

    src: str
    dst: str
    kind: str
    first_seen: float
    last_seen: float
    count: int = 1
    attrs: dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return f"{self.src}|{self.kind}|{self.dst}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "kind": self.kind,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "count": self.count,
            "attrs": dict(self.attrs),
        }


class BehaviourGraph:
    """A bounded, self-pruning graph of the host's behaviour."""

    def __init__(self, *, max_nodes: int = DEFAULT_MAX_NODES,
                 max_edges: int = DEFAULT_MAX_EDGES,
                 ttl: float = DEFAULT_TTL) -> None:
        self.max_nodes = max_nodes
        self.max_edges = max_edges
        self.ttl = ttl
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[str, GraphEdge] = {}
        self._out: dict[str, set[str]] = defaultdict(set)
        self._in: dict[str, set[str]] = defaultdict(set)

    # -- mutation ----------------------------------------------------------
    def touch_node(self, node_id: str, kind: str, label: str,
                   ts: float, attrs: dict[str, Any] | None = None) -> GraphNode:
        node = self.nodes.get(node_id)
        if node is None:
            node = GraphNode(id=node_id, kind=kind, label=label,
                             first_seen=ts, last_seen=ts)
            self.nodes[node_id] = node
        node.last_seen = ts
        node.count += 1
        if attrs:
            node.attrs.update(attrs)
        return node

    def link(self, src: str, dst: str, kind: str, ts: float,
             attrs: dict[str, Any] | None = None) -> GraphEdge:
        edge = self.edges.get(f"{src}|{kind}|{dst}")
        if edge is None:
            edge = GraphEdge(src=src, dst=dst, kind=kind,
                             first_seen=ts, last_seen=ts)
            self.edges[edge.id] = edge
            self._out[src].add(edge.id)
            self._in[dst].add(edge.id)
        edge.last_seen = ts
        edge.count += 1
        if attrs:
            edge.attrs.update(attrs)
        return edge

    # -- queries -----------------------------------------------------------
    def neighbours(self, node_id: str, *, direction: str = "out") -> list[GraphEdge]:
        if direction == "out":
            ids = self._out.get(node_id, set())
        elif direction == "in":
            ids = self._in.get(node_id, set())
        else:
            ids = self._out.get(node_id, set()) | self._in.get(node_id, set())
        return [self.edges[edge_id] for edge_id in ids if edge_id in self.edges]

    def path(self, src: str, dst: str, *, max_depth: int = 6) -> list[GraphEdge] | None:
        """The shortest chain of edges that links two nodes."""
        if src not in self.nodes or dst not in self.nodes:
            return None
        queue: deque[list[GraphEdge]] = deque([[]])
        visited = {src}
        while queue:
            path = queue.popleft()
            if len(path) >= max_depth:
                continue
            last = path[-1].dst if path else src
            for edge in self.neighbours(last, direction="out"):
                if edge.dst == dst:
                    return path + [edge]
                if edge.dst in visited:
                    continue
                visited.add(edge.dst)
                queue.append(path + [edge])
        return None

    def degree(self, node_id: str) -> int:
        return len(self._out.get(node_id, ())) + len(self._in.get(node_id, ()))

    def prune(self, now_ts: float | None = None) -> int:
        """Drop the nodes and edges that fell out of the time window."""
        moment = now_ts if now_ts is not None else now()
        cutoff = moment - self.ttl
        stale = [node_id for node_id, node in self.nodes.items()
                 if node.last_seen < cutoff]
        for node_id in stale:
            self.nodes.pop(node_id, None)
            for edge_id in list(self._out.get(node_id, ())):
                edge = self.edges.pop(edge_id, None)
                if edge is not None:
                    self._in.get(edge.dst, set()).discard(edge_id)
            for edge_id in list(self._in.get(node_id, ())):
                edge = self.edges.pop(edge_id, None)
                if edge is not None:
                    self._out.get(edge.src, set()).discard(edge_id)
            self._out.pop(node_id, None)
            self._in.pop(node_id, None)
        # Hard caps: the oldest nodes go first.
        if len(self.nodes) > self.max_nodes:
            ordered = sorted(self.nodes.values(), key=lambda node: node.last_seen)
            for node in ordered[: len(self.nodes) - self.max_nodes]:
                self.prune_one(node.id)
        if len(self.edges) > self.max_edges:
            ordered = sorted(self.edges.values(), key=lambda edge: edge.last_seen)
            for edge in ordered[: len(self.edges) - self.max_edges]:
                self._remove_edge(edge.id)
        return len(stale)

    def prune_one(self, node_id: str) -> None:
        self.nodes.pop(node_id, None)
        for edge_id in list(self._out.get(node_id, ())) + list(self._in.get(node_id, ())):
            self._remove_edge(edge_id)
        self._out.pop(node_id, None)
        self._in.pop(node_id, None)

    def _remove_edge(self, edge_id: str) -> None:
        edge = self.edges.pop(edge_id, None)
        if edge is None:
            return
        self._out.get(edge.src, set()).discard(edge_id)
        self._in.get(edge.dst, set()).discard(edge_id)

    # -- serialisation -----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [node.to_dict() for node in self.nodes.values()],
            "edges": [edge.to_dict() for edge in self.edges.values()],
            "stats": {
                "nodes": len(self.nodes),
                "edges": len(self.edges),
            },
        }

    def to_dot(self) -> str:
        """A Graphviz rendering, for the attack path visualisation."""
        lines = ["digraph aetherpulse {", "  rankdir=LR;"]
        colours = {
            NODE_PROCESS: "#4f8ef7",
            NODE_FILE: "#f7b84b",
            NODE_NET: "#57c785",
            NODE_USER: "#b57bee",
            NODE_CONTAINER: "#f77b4f",
        }
        for node in self.nodes.values():
            label = node.label.replace('"', "'")
            lines.append(f'  "{node.id}" [label="{label}", '
                         f'color="{colours.get(node.kind, "#888888")}"];')
        for edge in self.edges.values():
            lines.append(f'  "{edge.src}" -> "{edge.dst}" [label="{edge.kind}"];')
        lines.append("}")
        return "\n".join(lines)


# --------------------------------------------------------------------------
# sequence mining
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Sequence:
    """A chain of observed program names."""

    items: tuple[str, ...]

    def __str__(self) -> str:
        return " -> ".join(self.items)

    @property
    def key(self) -> str:
        return "->".join(self.items)


@dataclass(slots=True)
class SequenceVerdict:
    """The verdict of the miner about one observed chain."""

    sequence: Sequence
    probability: float
    expected: float
    seen: bool
    surprisal: float
    reason: str = ""
    #: The probability that a *new* child of the parent is anomalous.
    anomaly_probability: float = 0.0
    #: Whether the parent was observed often enough for the verdict to
    #: be actionable. An inconclusive verdict is never reported.
    conclusive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": list(self.sequence.items),
            "text": str(self.sequence),
            "probability": round(self.probability, 6),
            "expected": self.expected,
            "seen": self.seen,
            "surprisal": round(self.surprisal, 4),
            "reason": self.reason,
            "anomaly_probability": round(self.anomaly_probability, 6),
            "conclusive": self.conclusive,
        }


class SequenceMiner:
    """Learns the normal chains of the host and flags the abnormal ones.

    Two models work together:

    * an **n-gram table** counts the chains that were observed, so a
      chain that never occurred can be reported as "never seen";
    * a **Markov chain** over the transitions gives the probability of
      the chain, which turns "never seen" into "impossible".

    Both models decay with time, so a host whose workload changes does
    not keep raising false alarms forever.
    """

    def __init__(self, *, max_order: int = 4, max_chains: int = 20000,
                 decay_seconds: float = 86400.0,
                 min_probability: float = 0.001,
                 min_samples: int = 3,
                 min_parent_samples: int = 8) -> None:
        self.max_order = max(1, max_order)
        self.max_chains = max_chains
        self.decay_seconds = max(decay_seconds, 60.0)
        self.min_probability = min_probability
        self.min_samples = min_samples
        self.min_parent_samples = min_parent_samples
        #: chain key -> [count, last_seen]
        self.chains: dict[str, list[float]] = {}
        #: transition key -> [count, last_seen] (arrival order)
        self.transitions: dict[str, list[float]] = {}
        #: program name -> number of times it was seen as a chain start
        self.starts: dict[str, list[float]] = {}
        #: parent name -> how many children it was observed to spawn
        self.parent_totals: dict[str, float] = {}
        #: parent name -> how many distinct children it was seen with
        self.parent_vocab: dict[str, float] = {}
        #: parent name -> child name -> how often that child was seen.
        #: The ancestry table is kept apart from the arrival order
        #: transitions on purpose: the two answer different questions.
        self.parent_children: dict[str, dict[str, float]] = {}
        self.history: deque[str] = deque(maxlen=self.max_order * 4)
        self.samples = 0

    # -- learning ----------------------------------------------------------
    def observe(self, name: str, ts: float | None = None,
                chain: Sequence | None = None) -> None:
        """Record one program in the chain history.

        ``chain`` is the ancestry path of the process. When it is given,
        the model learns that path instead of the arrival order, which
        is what makes the verdict meaningful.
        """
        moment = ts if ts is not None else now()
        if not name:
            return
        self.samples += 1
        self.history.append(name)
        # The transition from the previous element.
        if len(self.history) >= 2:
            previous = self.history[-2]
            key = f"{previous}->{name}"
            self._bump(self.transitions, key, moment)
        self._bump(self.starts, name, moment)

        if chain is not None:
            items = list(chain.items)
            if len(items) >= 2:
                # Every parent -> child edge of the path.
                for index in range(len(items) - 1):
                    self._count_transition(items[index], items[index + 1], moment)
            # Every suffix of the path is an n-gram.
            for order in range(2, min(self.max_order, len(items)) + 1):
                window = tuple(items[-order:])
                self._bump(self.chains, "->".join(window), moment)
        else:
            items = list(self.history)
            for order in range(2, min(self.max_order, len(items)) + 1):
                window = tuple(items[-order:])
                self._bump(self.chains, "->".join(window), moment)
        self._enforce_cap()

    def _bump(self, table: dict[str, list[float]], key: str, ts: float) -> None:
        entry = table.get(key)
        if entry is None:
            table[key] = [1.0, ts]
        else:
            entry[0] += 1.0
            entry[1] = ts

    def _count_transition(self, parent: str, child: str, ts: float) -> None:
        """Record a parent -> child transition and the parent's statistics.

        The ancestry table is what the novelty rate is computed from, so
        it has to count *distinct children* per parent - not the number
        of times the same pair was seen, and not the arrival order.
        """
        children = self.parent_children.setdefault(parent, {})
        children[child] = children.get(child, 0.0) + 1.0
        self.parent_totals[parent] = self.parent_totals.get(parent, 0.0) + 1.0
        self.parent_vocab[parent] = float(len(children))

    def _enforce_cap(self) -> None:
        if len(self.chains) <= self.max_chains:
            return
        ordered = sorted(self.chains.items(), key=lambda item: item[1][1])
        for key, _ in ordered[: len(self.chains) - self.max_chains]:
            self.chains.pop(key, None)

    # -- scoring -----------------------------------------------------------
    def chain_probability(self, items: Sequence) -> float:
        """The probability of a chain, with parent-local smoothing.

        The probability of a child is conditioned on its own parent:
        a parent that has only ever spawned three programs makes a
        fourth one unlikely, while a parent that has spawned hundreds
        of them makes any new one unsurprising. Smoothing over the
        global vocabulary would punish every new child of every
        prolific parent, which is exactly the wrong behaviour.
        """
        if not items.items:
            return 1.0
        if len(items.items) == 1:
            total = sum(entry[0] for entry in self.starts.values())
            seen = self.starts.get(items.items[0], [0.0, 0.0])[0]
            return (seen + 1.0) / (total + len(self.starts) + 1.0)
        probability = 1.0
        for index in range(len(items.items) - 1):
            probability *= self.transition_probability(
                items.items[index], items.items[index + 1])
        return probability

    def transition_probability(self, parent: str, child: str) -> float:
        """P(child | parent).

        For a child the parent has spawned before, the empirical
        frequency is used. For a child it has never spawned, the
        probability is estimated from the parent's *novelty rate* - the
        share of its observations that were new children - so that a
        parent which routinely starts new services (systemd) is not
        punished for every new one, while a parent that always spawns
        the same few programs (bash) is.
        """
        total = self.parent_totals.get(parent, 0.0)
        vocabulary = self.parent_vocab.get(parent, 0.0)
        seen = self.parent_children.get(parent, {}).get(child, 0.0)
        if total > 0 and seen > 0:
            return seen / total
        novelty_rate = self.novelty_rate(parent)
        # A new child is unlikely exactly when the parent rarely
        # produces new children.
        return max(1e-6, (1.0 - novelty_rate) / (vocabulary + 1.0))

    def novelty_rate(self, parent: str) -> float:
        """The share of the parent's observations that were new children."""
        total = self.parent_totals.get(parent, 0.0)
        if total <= 0:
            return 1.0
        vocabulary = self.parent_vocab.get(parent, 0.0)
        return min(1.0, vocabulary / total)

    def anomaly_probability(self, parent: str, child: str) -> float:
        """The probability that a *new* child of this parent is anomalous.

        It is the complement of the parent's novelty rate: a parent
        that almost never produces new children makes a new one very
        suspicious.
        """
        if self.pair_seen(parent, child):
            return 0.0
        return max(1e-6, 1.0 - self.novelty_rate(parent))

    def pair_seen(self, parent: str, child: str) -> bool:
        """Whether this parent was ever seen with this child."""
        return child in self.parent_children.get(parent, {})

    def parent_observations(self, parent: str) -> float:
        return self.parent_totals.get(parent, 0.0)

    def chain_seen(self, items: Sequence) -> bool:
        return "->".join(items.items) in self.chains

    def evaluate(self, items: Sequence, *, ts: float | None = None) -> SequenceVerdict:
        """Score a chain against the learned model.

        The verdict is driven by the *last* transition of the chain,
        because that is the step that actually happened: a new program
        appearing under a parent that has never spawned it is the
        anomaly worth reporting - unless that parent routinely starts
        new programs.
        """
        seen = self.chain_seen(items)
        probability = self.chain_probability(items)
        expected = self.chains.get("->".join(items.items), [0.0, 0.0])[0]
        reason = ""
        anomaly_probability = 0.0
        conclusive = False
        surprisal = -math.log2(max(probability, 1e-12))

        if len(items.items) >= 2:
            parent, child = items.items[-2], items.items[-1]
            pair_known = self.pair_seen(parent, child)
            observations = self.parent_observations(parent)
            if not pair_known:
                anomaly_probability = self.anomaly_probability(parent, child)
                # The surprisal is the information content of the
                # novelty itself: the rarer it is for this parent to
                # start something new, the more surprising the event is.
                surprisal = -math.log2(max(1.0 - anomaly_probability, 1e-12))
                if observations >= self.min_parent_samples:
                    rate = self.novelty_rate(parent)
                    reason = (f"'{parent}' spawned {int(observations)} processes "
                              f"and only {int(self.parent_vocab.get(parent, 0))} "
                              f"distinct children ({rate:.0%} of its children "
                              f"were new); '{child}' is new")
                    conclusive = True
                elif observations > 0:
                    reason = (f"'{parent}' has only been seen "
                              f"{int(observations)} time(s), so the new "
                              f"child '{child}' is not yet conclusive")
            elif not seen:
                reason = "the exact chain was never observed before"
        if not reason and probability < self.min_probability:
            reason = "the chain is statistically improbable"
        return SequenceVerdict(
            sequence=items,
            probability=probability,
            expected=expected,
            seen=seen,
            surprisal=surprisal,
            reason=reason,
            anomaly_probability=anomaly_probability,
            conclusive=conclusive,
        )

    def frequent(self, limit: int = 20) -> list[tuple[str, float]]:
        """The most common chains, for the baseline report."""
        ordered = sorted(self.chains.items(), key=lambda item: item[1][0],
                         reverse=True)
        return [(key, entry[0]) for key, entry in ordered[:limit]]

    def prune(self, now_ts: float | None = None) -> int:
        """Forget the chains that fell out of the decay window."""
        moment = now_ts if now_ts is not None else now()
        cutoff = moment - self.decay_seconds
        removed = 0
        for table in (self.chains, self.transitions, self.starts):
            for key in [key for key, entry in table.items() if entry[1] < cutoff]:
                table.pop(key, None)
                removed += 1
        # The parent's statistics are rebuilt from the surviving
        # transitions, so they stay consistent with the table.
        self._rebuild_parent_stats()
        return removed

    def _rebuild_parent_stats(self) -> None:
        """Recompute the parent statistics from the ancestry table."""
        totals: dict[str, float] = defaultdict(float)
        vocabulary: dict[str, float] = defaultdict(float)
        for parent, children in self.parent_children.items():
            for _child, count in children.items():
                totals[parent] += count
            vocabulary[parent] = float(len(children))
        self.parent_totals = dict(totals)
        self.parent_vocab = dict(vocabulary)

    # -- persistence -------------------------------------------------------
    def to_state(self) -> dict[str, Any]:
        """The serialisable state of the model."""
        return {
            "version": 2,
            "samples": self.samples,
            "chains": {key: list(value) for key, value in self.chains.items()},
            "transitions": {key: list(value)
                            for key, value in self.transitions.items()},
            "starts": {key: list(value) for key, value in self.starts.items()},
            "parent_children": {
                parent: dict(children)
                for parent, children in self.parent_children.items()
            },
        }

    def load_state(self, state: dict[str, Any]) -> None:
        """Restore a previously saved model."""
        if not isinstance(state, dict):
            return
        self.samples = int(state.get("samples", 0) or 0)
        for table_name, target in (("chains", self.chains),
                                   ("transitions", self.transitions),
                                   ("starts", self.starts)):
            source = state.get(table_name) or {}
            if not isinstance(source, dict):
                continue
            for key, value in source.items():
                if isinstance(value, (list, tuple)) and len(value) >= 2:
                    target[str(key)] = [float(value[0]), float(value[1])]
        ancestry = state.get("parent_children")
        if isinstance(ancestry, dict):
            for parent, children in ancestry.items():
                if not isinstance(children, dict):
                    continue
                table = self.parent_children.setdefault(str(parent), {})
                for child, count in children.items():
                    try:
                        table[str(child)] = float(count)
                    except (TypeError, ValueError):
                        continue
        else:
            # A model saved by an older version: the ancestry table is
            # approximated from the arrival order transitions, which is
            # the best that can be done with what was stored.
            for key, entry in self.transitions.items():
                parent, _, child = key.partition("->")
                table = self.parent_children.setdefault(parent, {})
                table[child] = table.get(child, 0.0) + float(entry[0])
        self._rebuild_parent_stats()

    def save(self, path: str | Path) -> None:
        """Write the model to a JSON file."""
        import json
        file_path = Path(path).expanduser()
        file_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = file_path.with_suffix(file_path.suffix + ".tmp")
        temporary.write_text(json.dumps(self.to_state(), ensure_ascii=False),
                             encoding="utf-8")
        temporary.replace(file_path)

    def load(self, path: str | Path) -> bool:
        """Read the model from a JSON file."""
        import json
        file_path = Path(path).expanduser()
        if not file_path.exists():
            return False
        try:
            state = json.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        self.load_state(state)
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "samples": self.samples,
            "chains": len(self.chains),
            "transitions": len(self.transitions),
            "programs": len(self.starts),
            "frequent": [{"chain": key, "count": count}
                         for key, count in self.frequent(10)],
        }


# --------------------------------------------------------------------------
# the engine that turns signals into graph edges and verdicts
# --------------------------------------------------------------------------
_SAFE_NAME = re.compile(r"[^a-zA-Z0-9_.:+-]+")

#: Kernel threads are not behaviour of the host's users, and their
#: execution order is an artefact of the scheduler. They would drown
#: the sequence miner in noise, so they are excluded.
KERNEL_THREAD_NAMES = frozenset({
    "kthreadd", "kauditd", "khungtaskd", "oom_reaper", "kcompactd0",
    "ksoftirqd/N", "migration/0", "rcu_sched", "rcu_bh", "watchdog/0",
    "watchdog/1", "kdevtmpfs", "writeback", "kworker/u8:0", "kworker/u8:1",
    "kworker/u8:2", "kworker/u8:3", "kworker/u8:4", "kworker/u8:5",
    "kworker/u8:6", "kworker/u8:7", "kworker/u8:8", "kworker/u8:9",
    "kworker/u8:10", "kworker/u8:11", "kworker/u8:12", "kworker/u8:13",
    "kworker/u8:14", "kworker/u8:15", "kworker/u16:0", "kworker/u16:1",
    "kworker/u16:2", "kworker/u16:3", "kworker/u16:4", "kworker/u16:5",
    "kworker/u16:6", "kworker/u16:7", "kworker/u16:8", "kworker/u16:9",
    "kworker/u16:10", "kworker/u16:11", "kworker/u16:12", "kworker/u16:13",
    "kworker/u16:14", "kworker/u16:15",
})


def is_kernel_thread(name: str, parent_pid: Any,
                     kernel_flag: Any = None) -> bool:
    """Whether the process is a kernel thread rather than user activity.

    The authoritative answer comes from the ``PF_KTHREAD`` flag in
    ``/proc/<pid>/stat``; the name based heuristic is only the fallback
    for the collectors that cannot provide the flag.
    """
    if kernel_flag is not None:
        try:
            if bool(kernel_flag):
                return True
        except (TypeError, ValueError):
            pass
    if parent_pid in (2, 0):
        # On Linux every kernel thread is a child of kthreadd (pid 2).
        if name in KERNEL_THREAD_NAMES or name.startswith(("kworker", "ksoftirqd",
                                                           "rcu_", "migration/",
                                                           "watchdog/", "irq/")):
            return True
    return False


def _clean(value: str, limit: int = 80) -> str:
    return _SAFE_NAME.sub("_", value)[:limit]


class BehaviourEngine:
    """Feeds signals into the graph and the sequence miner.

    The engine is deliberately cheap: it only looks at the entity
    dictionaries that the collectors already produced, and it keeps a
    bounded amount of state.
    """

    def __init__(self, *, graph: BehaviourGraph | None = None,
                 miner: SequenceMiner | None = None,
                 enabled: bool = True) -> None:
        self.graph = graph or BehaviourGraph()
        self.miner = miner or SequenceMiner()
        self.enabled = enabled
        self.verdicts: list[SequenceVerdict] = []
        self._recent: deque[tuple[str, float]] = deque(maxlen=256)
        #: pid -> the chain of ancestors that led to it.
        self._ancestry: dict[int, tuple[str, ...]] = {}
        self._ancestry_ts: dict[int, float] = {}
        #: The initial snapshot, waiting for its parents to be resolved.
        self._pending: dict[int, tuple[Signal, dict[str, Any], float]] = {}

    # -- ingestion ---------------------------------------------------------
    def observe(self, signal: Signal) -> SequenceVerdict | None:
        """Update the graph and the miner with one signal."""
        if not self.enabled:
            return None
        entities = signal.entities
        ts = signal.ts
        category = signal.category

        if category == "process":
            if signal.attrs.get("initial"):
                # The snapshot is reported in PID order, which is not the
                # order of the process tree. The entries are buffered and
                # replayed parents-first, so that every chain is built
                # from the real ancestry.
                pid = entities.get("pid")
                try:
                    self._pending[int(pid)] = (signal, entities, ts)
                except (TypeError, ValueError):
                    pass
                return None
            return self._observe_process(signal, entities, ts)
        if category == "network":
            self._observe_network(signal, entities, ts)
        return None

    def _flush_pending(self) -> None:
        """Replay the buffered snapshot in topological order."""
        if not self._pending:
            return
        children: dict[Any, list[int]] = defaultdict(list)
        for pid, entry in self._pending.items():
            children[entry[1].get("ppid")].append(pid)
        ready = [pid for pid, entry in self._pending.items()
                 if entry[1].get("ppid") not in self._pending]
        while ready:
            pid = ready.pop()
            entry = self._pending.pop(pid, None)
            if entry is None:
                continue
            signal, entities, ts = entry
            self._observe_process(signal, entities, ts, teach_only=True)
            for child in children.get(pid, ()):
                ready.append(child)

    def flush(self) -> int:
        """Resolve the buffered snapshot.

        The snapshot is only complete at the end of a collection cycle,
        so the engine calls this once the cycle has delivered every
        signal. Until then the entries stay buffered, so that the
        parents are known before the children are chained.
        """
        return len(self._pending) if not self._pending else self._flush_count()

    def _flush_count(self) -> int:
        count = len(self._pending)
        self._flush_pending()
        return count

    def _observe_process(self, signal: Signal, entities: dict[str, Any],
                         ts: float, teach_only: bool = False) -> SequenceVerdict | None:
        pid = entities.get("pid")
        name = str(entities.get("process") or "")
        if not name:
            return None
        parent_pid = entities.get("ppid")
        parent_name = str(entities.get("parent_process") or "")
        user = str(entities.get("user") or "")
        if is_kernel_thread(name, parent_pid, entities.get("kernel_thread")):
            return None

        node_id = f"proc:{pid}:{name}"
        self.graph.touch_node(node_id, NODE_PROCESS, name, ts,
                              {"pid": pid, "ppid": parent_pid, "user": user})
        if parent_pid and parent_name:
            parent_id = f"proc:{parent_pid}:{parent_name}"
            self.graph.touch_node(parent_id, NODE_PROCESS, parent_name, ts)
            self.graph.link(parent_id, node_id, EDGE_SPAWNED, ts)
        if user:
            user_id = f"user:{user}"
            self.graph.touch_node(user_id, NODE_USER, user, ts)
            self.graph.link(user_id, node_id, EDGE_AUTH, ts)
        container = entities.get("container")
        if container:
            container_id = f"container:{container}"
            self.graph.touch_node(container_id, NODE_CONTAINER,
                                  str(container), ts)
            self.graph.link(container_id, node_id, EDGE_CONTAINED, ts)

        # The chain of a process is the path through its ancestors, not
        # the order in which the census happened to report it. This is
        # the difference between "bash -> curl -> sh" (a real chain)
        # and an arbitrary list of unrelated programs.
        chain = self._chain_for(pid, parent_pid, name, ts)

        # The verdict has to be computed *before* the model is updated:
        # the question is "how surprising was this event compared to
        # what the host did before it", not "how surprising is it now
        # that it has happened".
        verdict = None
        if not (teach_only or signal.attrs.get("initial")):
            verdict = self.miner.evaluate(chain, ts=ts)

        # The initial snapshot describes the state of the host, not a
        # sequence of events. It still teaches the model - otherwise
        # every process whose parent was already running would look
        # brand new - but it never raises an alert by itself.
        self.miner.observe(name, ts, chain=chain)

        if verdict is None:
            return None
        self.verdicts.append(verdict)
        if len(self.verdicts) > 500:
            self.verdicts.pop(0)
        return verdict

    def _chain_for(self, pid: Any, parent_pid: Any, name: str,
                   ts: float) -> Sequence:
        """The ancestry chain of a process."""
        parent_chain = self._ancestry.get(parent_pid) if parent_pid else None
        if not parent_chain:
            # The parent was not observed (it was already running when
            # the engine started), so the chain starts here.
            parent_chain = ()
        # The chain is exactly as long as the order the model learns,
        # so that every evaluated chain has a matching n-gram.
        chain = (parent_chain + (name,))[-self.miner.max_order:]
        try:
            key = int(pid)
        except (TypeError, ValueError):
            return Sequence(chain)
        self._ancestry[key] = chain
        self._ancestry_ts[key] = ts
        return Sequence(chain)

    def prune_ancestry(self, now_ts: float | None = None) -> int:
        """Forget the ancestors that are long gone."""
        moment = now_ts if now_ts is not None else now()
        cutoff = moment - 900.0
        stale = [pid for pid, stamp in self._ancestry_ts.items() if stamp < cutoff]
        for pid in stale:
            self._ancestry.pop(pid, None)
            self._ancestry_ts.pop(pid, None)
        return len(stale)

    def _observe_network(self, signal: Signal, entities: dict[str, Any],
                         ts: float) -> None:
        dst = str(entities.get("dst_ip") or "")
        if not dst:
            return
        peer_id = f"net:{dst}:{entities.get('dst_port', '')}"
        self.graph.touch_node(peer_id, NODE_NET, dst, ts,
                              {"port": entities.get("dst_port")})
        pid = entities.get("pid")
        name = str(entities.get("process") or "")
        if pid and name:
            node_id = f"proc:{pid}:{name}"
            if node_id in self.graph.nodes:
                self.graph.link(node_id, peer_id, EDGE_CONNECTED, ts)

    # -- reporting ---------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "graph": {
                "nodes": len(self.graph.nodes),
                "edges": len(self.graph.edges),
            },
            "miner": self.miner.to_dict(),
            "recent_verdicts": len(self.verdicts),
        }

    def unusual_sequences(self, limit: int = 10) -> list[SequenceVerdict]:
        """The chains that were the most surprising."""
        candidates = [verdict for verdict in self.verdicts
                      if verdict.reason]
        candidates.sort(key=lambda verdict: verdict.surprisal, reverse=True)
        return candidates[:limit]

    def attack_paths(self, limit: int = 10) -> list[dict[str, Any]]:
        """The chains of the graph that lead to a suspicious destination."""
        paths: list[dict[str, Any]] = []
        for node in self.graph.nodes.values():
            if node.kind != NODE_NET:
                continue
            for edge in self.graph.neighbours(node.id, direction="in"):
                source = self.graph.nodes.get(edge.src)
                if source is None:
                    continue
                for outer in self.graph.neighbours(source.id, direction="in"):
                    origin = self.graph.nodes.get(outer.src)
                    if origin is None:
                        continue
                    paths.append({
                        "origin": origin.to_dict(),
                        "middle": source.to_dict(),
                        "target": node.to_dict(),
                        "steps": [outer.to_dict(), edge.to_dict()],
                        "length": 2,
                    })
                    if len(paths) >= limit:
                        return paths
        return paths


# --------------------------------------------------------------------------
# the rule that turns an unusual chain into an alert
# --------------------------------------------------------------------------
class SequenceAnomalyRule(Rule):
    """A detection rule backed by the sequence miner.

    It needs the shared :class:`BehaviourEngine` state, but the engine
    treats it exactly like any other rule: it is indexed by category,
    evaluated per signal and produces alerts with evidence.
    """

    name = "sequence_anomaly"
    categories = ("process", "network")
    severity = Severity.MEDIUM
    stage = Stage.PATH
    description = "A chain of programs that this host has never produced before"
    recommendation = ("Compare the chain with the documented activity of the "
                      "host and the parent process of the first step.")
    mitre: tuple[str, ...] = ("T1059",)

    def __init__(self, context: RuleContext, behaviour: BehaviourEngine, *,
                 min_surprisal: float = 4.0, min_samples: int = 40,
                 severity: Severity | None = None) -> None:
        # The base class calls reset() during construction, so the
        # per-run state has to exist before that happens.
        self._reported: set[str] = set()
        self._reported_order: list[str] = []
        super().__init__(context)
        self.behaviour = behaviour
        self.min_surprisal = min_surprisal
        self.min_samples = min_samples
        if severity is not None:
            self.severity = severity

    def reset(self) -> None:
        self._reported.clear()
        self._reported_order.clear()

    def evaluate(self, signal: Signal) -> Alert | None:
        """Observe the signal and report an unusual chain."""
        verdict = self.behaviour.observe(signal)
        if verdict is None:
            return None
        if self.behaviour.miner.samples < self.min_samples:
            return None
        # Only a conclusive verdict is reportable: the parent has to
        # have been observed often enough for "this parent never
        # spawns that" to mean something.
        if not verdict.conclusive:
            return None
        if verdict.surprisal < self.min_surprisal:
            return None
        key = verdict.sequence.key
        if key in self._reported:
            return None
        self._reported.add(key)
        self._reported_order.append(key)
        if len(self._reported_order) > 500:
            self._reported.discard(self._reported_order.pop(0))
        severity = self.severity
        if not verdict.seen:
            severity = Severity.HIGH
        alert = self.alert(
            signal,
            f"Unusual process chain: {verdict.sequence}",
            (f"The chain '{verdict.sequence}' has a probability of "
             f"{verdict.probability:.4f} on this host "
             f"({verdict.surprisal:.1f} bits of surprisal). "
             f"{verdict.reason or 'The chain is statistically improbable.'}"),
            severity=severity,
            stage=Stage.PATH,
            score=min(100.0, verdict.surprisal * 6.0),
            evidence=[{"kind": "sequence", "name": "chain",
                       "selection": str(verdict.sequence)},
                      {"kind": "sequence_probability", "name": "probability",
                       "selection": f"{verdict.probability:.6f}"},
                      {"kind": "sequence_surprisal", "name": "surprisal_bits",
                       "selection": f"{verdict.surprisal:.2f}"}],
        )
        if alert is not None:
            alert.mitre = list(self.mitre)
        return alert
