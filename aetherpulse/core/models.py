"""Core data model: signals, alerts, incidents and timeline entries.

The model is intentionally flat and JSON-friendly so that every artefact can
be persisted in SQLite and rendered without a serializer dependency.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def now() -> float:
    """Wall-clock timestamp (seconds since epoch, float)."""
    return time.time()


def stable_id(*parts: Any) -> str:
    """Deterministic short id derived from the given parts.

    Deterministic ids let the correlator deduplicate the same logical event
    across collector restarts without keeping an unbounded set in memory.
    """
    digest = hashlib.blake2s(digest_size=8)
    for part in parts:
        digest.update(str(part).encode("utf-8", "replace"))
        digest.update(b"\x1f")
    return digest.hexdigest()


def jsonable(value: Any) -> Any:
    """Best-effort conversion of arbitrary values into JSON-safe data."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(v) for v in value]
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


# --------------------------------------------------------------------------
# enums
# --------------------------------------------------------------------------
class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def highest(cls, values: Iterable[Severity]) -> Severity:
        best = cls.INFO
        for value in values:
            if value.rank > best.rank:
                best = value
        return best


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Stage(str, Enum):
    """The three narrative stages requested for the incident timeline.

    ``SOURCE``  - where the behaviour originated (who/what started it).
    ``PATH``    - how it travelled (the execution or communication path).
    ``RESULT``  - what it achieved (impact, exfiltration, persistence).
    """

    SOURCE = "source"
    PATH = "path"
    RESULT = "result"
    CONTEXT = "context"


class EntityKind(str, Enum):
    HOST = "host"
    IP = "ip"
    PORT = "port"
    PID = "pid"
    PROCESS = "process"
    USER = "user"
    FILE = "file"
    UNIT = "unit"
    DOMAIN = "domain"
    SESSION = "session"


# --------------------------------------------------------------------------
# signal - a normalised observation produced by a collector
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Signal:
    """A normalised observation emitted by a collector.

    Collectors never make judgements; they only describe what they saw. Rule
    engines turn signals into alerts, so the same signal can feed several
    independent detections.
    """

    ts: float
    collector: str
    host: str
    category: str
    action: str
    stage_hint: Stage = Stage.CONTEXT
    severity_hint: Severity = Severity.INFO
    score_hint: float = 0.0
    entities: dict[str, Any] = field(default_factory=dict)
    attrs: dict[str, Any] = field(default_factory=dict)
    raw: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = stable_id(
                self.ts,
                self.collector,
                self.category,
                self.action,
                self.entities.get("src_ip", ""),
                self.entities.get("dst_ip", ""),
                self.entities.get("dst_port", ""),
                self.entities.get("pid", ""),
                self.raw[:128],
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "collector": self.collector,
            "host": self.host,
            "category": self.category,
            "action": self.action,
            "stage_hint": self.stage_hint.value,
            "severity_hint": self.severity_hint.value,
            "score_hint": self.score_hint,
            "entities": jsonable(self.entities),
            "attrs": jsonable(self.attrs),
            "raw": self.raw[:2048],
        }


# --------------------------------------------------------------------------
# alert - a rule verdict
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Alert:
    """A detection produced by a rule, always backed by evidence."""

    rule: str
    title: str
    description: str
    severity: Severity
    ts: float
    stage: Stage
    score: float = 0.0
    entities: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    recommendation: str = ""
    mitre: list[str] = field(default_factory=list)
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = stable_id(
                self.rule,
                self.ts // 1,
                self.entities.get("src_ip", ""),
                self.entities.get("dst_ip", ""),
                self.entities.get("user", ""),
                self.entities.get("pid", ""),
                self.title,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule": self.rule,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "stage": self.stage.value,
            "score": round(self.score, 3),
            "ts": self.ts,
            "entities": jsonable(self.entities),
            "evidence": jsonable(self.evidence),
            "recommendation": self.recommendation,
            "mitre": list(self.mitre),
        }


# --------------------------------------------------------------------------
# timeline
# --------------------------------------------------------------------------
@dataclass(slots=True)
class TimelineEntry:
    """One entry of the incident narrative."""

    ts: float
    stage: Stage
    title: str
    description: str
    actor: str = ""
    entities: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    alert_refs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "stage": self.stage.value,
            "title": self.title,
            "description": self.description,
            "actor": self.actor,
            "entities": jsonable(self.entities),
            "evidence": jsonable(self.evidence),
            "alert_refs": list(self.alert_refs),
        }


# --------------------------------------------------------------------------
# incident
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Incident:
    """A correlated cluster of alerts with a causal timeline."""

    id: str
    title: str
    severity: Severity
    score: float
    first_seen: float
    last_seen: float
    summary: str = ""
    entities: dict[str, Any] = field(default_factory=dict)
    alerts: list[Alert] = field(default_factory=list)
    timeline: list[TimelineEntry] = field(default_factory=list)
    status: str = "open"
    #: The generated attack story (filled in by the correlator).
    story: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "score": round(self.score, 3),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "summary": self.summary,
            "status": self.status,
            "entities": jsonable(self.entities),
            "alerts": [a.to_dict() for a in self.alerts],
            "timeline": [t.to_dict() for t in self.timeline],
            "story": jsonable(self.story),
        }


# --------------------------------------------------------------------------
# flow - normalised network flow record
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Flow:
    """A network flow as observed through /proc/net (no packet capture)."""

    ts: float
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str = ""
    inode: int = 0
    uid: int = -1
    pid: int | None = None
    process: str = ""
    host: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "proto": self.proto,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "state": self.state,
            "inode": self.inode,
            "uid": self.uid,
            "pid": self.pid,
            "process": self.process,
            "host": self.host,
        }
