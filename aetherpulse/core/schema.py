"""Enterprise Event & Entity Schema — the contract every plane speaks.

AetherPulse 0.4+ treats every observation as a first-class Event with
stable Entity identities. This is the foundation for:

* Causal attack graphs (Process → File → Socket → User → Container)
* Distributed agents (same IDs across hosts and reboots within a boot)
* Blast-radius and Patient-Zero computation
* Safe correlation across Sigma / behaviour / eBPF / logs

Identity rules
--------------
Process   : ``{boot_id}:{pid}:{start_time_ns}``
File      : ``{dev}:{inode}``  (+ path as label, hash when known)
Socket    : ``{proto}:{src_ip}:{src_port}->{dst_ip}:{dst_port}``
User/Cred : ``uid:{uid}`` or ``user:{name}``
Container : ``cgroup:{cgroup_id}`` or ``container:{id}``
Host      : ``host:{hostname}`` or boot_id

All events carry ``entity_refs`` so the graph and story engines never
have to re-derive identity from raw fields.
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .models import Severity, Stage, now

# ---------------------------------------------------------------------------
# Boot identity (stable for the lifetime of a kernel boot)
# ---------------------------------------------------------------------------

_BOOT_ID: str | None = None


def boot_id() -> str:
    """Kernel boot identifier (or a process-lifetime fallback)."""
    global _BOOT_ID
    if _BOOT_ID is not None:
        return _BOOT_ID
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            _BOOT_ID = f.read().strip()
            return _BOOT_ID
    except OSError:
        pass
    # Fallback: hash of (pid, start of this process) — only stable inside
    # one agent run, but still better than a bare pid.
    _BOOT_ID = hashlib.blake2s(
        f"{os.getpid()}:{time.time_ns()}".encode(), digest_size=8
    ).hexdigest()
    return _BOOT_ID


# ---------------------------------------------------------------------------
# Entity kinds & composite IDs
# ---------------------------------------------------------------------------

class EntityKind(str, Enum):
    PROCESS = "process"
    FILE = "file"
    SOCKET = "socket"
    USER = "user"
    CONTAINER = "container"
    HOST = "host"
    MODULE = "module"
    DOMAIN = "domain"
    IP = "ip"


def process_entity_id(pid: int, start_time_ns: int = 0, boot: str | None = None) -> str:
    b = boot or boot_id()
    return f"proc:{b}:{pid}:{start_time_ns or 0}"


def file_entity_id(dev: int = 0, inode: int = 0, path: str = "") -> str:
    if dev and inode:
        return f"file:{dev}:{inode}"
    if path:
        digest = hashlib.blake2s(path.encode("utf-8", "replace"), digest_size=8).hexdigest()
        return f"file:path:{digest}"
    return "file:unknown"


def socket_entity_id(
    proto: str = "tcp",
    src_ip: str = "",
    src_port: int = 0,
    dst_ip: str = "",
    dst_port: int = 0,
) -> str:
    return f"sock:{proto}:{src_ip}:{src_port}->{dst_ip}:{dst_port}"


def user_entity_id(uid: int = -1, name: str = "") -> str:
    if name:
        return f"user:{name}"
    return f"uid:{uid}"


def container_entity_id(cgroup_id: int = 0, container_id: str = "") -> str:
    if container_id:
        return f"ctr:{container_id}"
    if cgroup_id:
        return f"cgroup:{cgroup_id}"
    return "ctr:unknown"


def host_entity_id(hostname: str = "") -> str:
    return f"host:{hostname or 'localhost'}"


# ---------------------------------------------------------------------------
# Edge kinds (causal / behavioural relations)
# ---------------------------------------------------------------------------

class EdgeKind(str, Enum):
    SPAWNED = "SPAWNED"
    OPENED = "OPENED"
    WRITTEN = "WRITTEN"
    EXECUTED = "EXECUTED"
    CONNECTED_TO = "CONNECTED_TO"
    INJECTED_INTO = "INJECTED_INTO"
    PRIV_ESCALATED = "PRIV_ESCALATED"
    ACCESSED_CRED = "ACCESSED_CRED"
    LOADED_MODULE = "LOADED_MODULE"
    CONTAINED_IN = "CONTAINED_IN"
    AUTHENTICATED_AS = "AUTHENTICATED_AS"


# ---------------------------------------------------------------------------
# Canonical Event (enterprise envelope)
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class EntityRef:
    """A pointer from an Event to a graph node."""

    kind: EntityKind
    id: str
    role: str = ""          # e.g. "actor", "target", "parent", "path"
    label: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value if isinstance(self.kind, Enum) else self.kind,
            "id": self.id,
            "role": self.role,
            "label": self.label,
            "attrs": self.attrs,
        }


@dataclass(slots=True)
class Event:
    """Canonical telemetry event used by graph, detection, response and storage.

    Collectors still emit the lighter ``Signal`` for backward compatibility.
    The engine upgrades high-value Signals into Events before graph/correlation.
    """

    ts: float
    host: str
    source: str                     # collector name: ebpf, procscan, log, ...
    category: str                   # process | file | network | kernel | security
    action: str
    severity: Severity = Severity.INFO
    stage: Stage = Stage.CONTEXT
    entity_refs: list[EntityRef] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)
    raw: str = ""
    confidence: float = 0.5         # 0..1 — used by response policy
    id: str = ""
    boot: str = ""

    def __post_init__(self) -> None:
        if not self.boot:
            self.boot = boot_id()
        if not self.id:
            parts = [
                str(self.ts),
                self.host,
                self.source,
                self.category,
                self.action,
                self.raw[:96],
            ]
            for ref in self.entity_refs[:4]:
                parts.append(ref.id)
            digest = hashlib.blake2s(digest_size=10)
            for p in parts:
                digest.update(str(p).encode("utf-8", "replace"))
                digest.update(b"\x1f")
            self.id = digest.hexdigest()

    def actor_process_id(self) -> str | None:
        for ref in self.entity_refs:
            if ref.kind == EntityKind.PROCESS and ref.role in ("actor", "process", ""):
                return ref.id
        for ref in self.entity_refs:
            if ref.kind == EntityKind.PROCESS:
                return ref.id
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "boot": self.boot,
            "host": self.host,
            "source": self.source,
            "category": self.category,
            "action": self.action,
            "severity": self.severity.value if isinstance(self.severity, Enum) else self.severity,
            "stage": self.stage.value if isinstance(self.stage, Enum) else self.stage,
            "confidence": self.confidence,
            "entity_refs": [r.to_dict() for r in self.entity_refs],
            "attrs": self.attrs,
            "raw": self.raw,
        }


def signal_to_event(signal: Any, boot: str | None = None) -> Event:
    """Promote a legacy Signal into a canonical Event with entity refs."""
    from .models import Signal  # local to avoid cycles at import time

    if not isinstance(signal, Signal):
        raise TypeError("expected Signal")

    ents = signal.entities or {}
    refs: list[EntityRef] = []

    pid = int(ents.get("pid") or 0)
    start_ns = int(ents.get("start_time_ns") or 0)
    if pid:
        refs.append(EntityRef(
            kind=EntityKind.PROCESS,
            id=process_entity_id(pid, start_ns, boot),
            role="actor",
            label=str(ents.get("process") or ents.get("exe") or pid),
            attrs={
                "pid": pid,
                "ppid": ents.get("ppid"),
                "uid": ents.get("uid"),
                "exe": ents.get("exe"),
                "cmdline": (ents.get("cmdline") or "")[:512],
                "cgroup_id": ents.get("cgroup_id"),
            },
        ))
        ppid = int(ents.get("ppid") or 0)
        if ppid and ppid != pid:
            refs.append(EntityRef(
                kind=EntityKind.PROCESS,
                id=process_entity_id(ppid, 0, boot),
                role="parent",
                label=str(ppid),
            ))

    path = ents.get("path") or ""
    if path or signal.category == "file":
        refs.append(EntityRef(
            kind=EntityKind.FILE,
            id=file_entity_id(path=str(path)),
            role="target",
            label=str(path),
        ))

    if signal.category == "network" or ents.get("dst_ip"):
        refs.append(EntityRef(
            kind=EntityKind.SOCKET,
            id=socket_entity_id(
                proto=str(ents.get("proto") or "tcp"),
                src_ip=str(ents.get("src_ip") or ""),
                src_port=int(ents.get("src_port") or 0),
                dst_ip=str(ents.get("dst_ip") or ""),
                dst_port=int(ents.get("dst_port") or 0),
            ),
            role="flow",
            label=f"{ents.get('dst_ip', '')}:{ents.get('dst_port', '')}",
            attrs={
                "src_ip": ents.get("src_ip"),
                "dst_ip": ents.get("dst_ip"),
                "dst_port": ents.get("dst_port"),
                "proto": ents.get("proto"),
            },
        ))

    uid = ents.get("uid")
    if uid is not None and int(uid) >= 0:
        refs.append(EntityRef(
            kind=EntityKind.USER,
            id=user_entity_id(uid=int(uid), name=str(ents.get("user") or "")),
            role="cred",
            label=str(ents.get("user") or uid),
        ))

    cgroup_id = int(ents.get("cgroup_id") or 0)
    if cgroup_id:
        refs.append(EntityRef(
            kind=EntityKind.CONTAINER,
            id=container_entity_id(cgroup_id=cgroup_id),
            role="runtime",
            label=str(cgroup_id),
        ))

    refs.append(EntityRef(
        kind=EntityKind.HOST,
        id=host_entity_id(signal.host),
        role="host",
        label=signal.host,
    ))

    conf = 0.55
    if signal.collector == "ebpf":
        conf = 0.85
    elif signal.collector in ("kernel_events", "execwatch"):
        conf = 0.7

    return Event(
        ts=signal.ts or now(),
        host=signal.host,
        source=signal.collector,
        category=signal.category,
        action=signal.action,
        severity=signal.severity_hint or Severity.INFO,
        stage=signal.stage_hint or Stage.CONTEXT,
        entity_refs=refs,
        attrs=dict(signal.attrs or {}),
        raw=signal.raw or "",
        confidence=conf,
        boot=boot or boot_id(),
    )
