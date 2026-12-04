"""Behavioural baseline learning and deviation scoring.

Static thresholds catch known-bad patterns. A baseline catches the
*unknown*: the destination this host never talks to, the port it never
uses, the account that never logs in from this source.

The baseline is learned passively from the traffic the engine observes.
It is deliberately conservative: a destination only becomes "normal" after
it has been seen repeatedly, and the profile is persisted so a restart
does not lose the knowledge.

Nothing here needs privileges, and the profile is a few kilobytes.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Severity, Signal, now

# A destination must be seen this many times before it counts as normal.
LEARNING_THRESHOLD = 3

# Decay factor per hour for the observation counters.
DECAY_PER_HOUR = 0.85


@dataclass(slots=True)
class HostProfile:
    """What "normal" looks like for one host."""

    destinations: dict[str, dict[str, Any]] = field(default_factory=dict)
    ports: dict[int, dict[str, Any]] = field(default_factory=dict)
    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    processes: dict[str, dict[str, Any]] = field(default_factory=dict)
    updated_at: float = field(default_factory=now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "destinations": self.destinations,
            "ports": self.ports,
            "users": self.users,
            "processes": self.processes,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HostProfile:
        return cls(
            destinations=dict(data.get("destinations", {})),
            ports={int(k): v for k, v in dict(data.get("ports", {})).items()},
            users=dict(data.get("users", {})),
            processes=dict(data.get("processes", {})),
            updated_at=float(data.get("updated_at", now())),
        )


class Baseline:
    """Learns and applies a behavioural profile."""

    name = "baseline"

    def __init__(self, path: str | Path | None = None, *,
                 learning_window: float = 7 * 24 * 3600.0,
                 min_observations: int = LEARNING_THRESHOLD) -> None:
        self.path = Path(path).expanduser() if path else None
        self.learning_window = learning_window
        self.min_observations = min_observations
        self.profiles: dict[str, HostProfile] = {}
        self._pending: dict[str, list[Signal]] = defaultdict(list)
        self._emitted: set[str] = set()
        self.learning = True

    # -- persistence -------------------------------------------------------
    def load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        for host, profile in data.get("profiles", {}).items():
            self.profiles[host] = HostProfile.from_dict(profile)

    def save(self) -> None:
        if not self.path:
            return
        payload = {
            "version": 1,
            "saved_at": now(),
            "profiles": {host: profile.to_dict() for host, profile in self.profiles.items()},
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError:
            pass

    # -- learning ----------------------------------------------------------
    def _profile(self, host: str) -> HostProfile:
        profile = self.profiles.get(host)
        if profile is None:
            profile = HostProfile()
            self.profiles[host] = profile
        return profile

    @staticmethod
    def _decay(entry: dict[str, Any], now_ts: float) -> dict[str, Any]:
        """Apply time decay so old observations lose influence."""
        updated = float(entry.get("updated_at", now_ts))
        hours = max(0.0, (now_ts - updated) / 3600.0)
        factor = DECAY_PER_HOUR ** hours
        entry["count"] = float(entry.get("count", 0.0)) * factor + 1.0
        entry["updated_at"] = now_ts
        return entry

    def observe(self, signal: Signal) -> None:
        """Record an observation into the profile."""
        if not self.learning:
            return
        profile = self._profile(signal.host)
        ts = signal.ts

        dst = signal.entities.get("dst_ip")
        if dst and signal.category == "network":
            entry = profile.destinations.setdefault(dst, {"count": 0.0, "ports": {}})
            self._decay(entry, ts)
            port = str(signal.entities.get("dst_port", ""))
            entry["ports"][port] = float(entry["ports"].get(port, 0.0)) + 1.0

        port = signal.entities.get("dst_port")
        if port:
            key = int(port) if str(port).isdigit() else 0
            if key:
                entry = profile.ports.setdefault(key, {"count": 0.0})
                self._decay(entry, ts)

        user = signal.entities.get("user")
        if user:
            entry = profile.users.setdefault(str(user), {"count": 0.0})
            self._decay(entry, ts)

        process = signal.entities.get("process")
        if process:
            entry = profile.processes.setdefault(str(process), {"count": 0.0})
            self._decay(entry, ts)

    # -- evaluation --------------------------------------------------------
    def evaluate(self, signal: Signal) -> list[dict[str, Any]]:
        """Return deviation findings for a signal."""
        if not self.learning:
            return []
        profile = self.profiles.get(signal.host)
        if profile is None:
            return []

        findings: list[dict[str, Any]] = []
        dst = signal.entities.get("dst_ip")
        port = signal.entities.get("dst_port")
        src = signal.entities.get("src_ip")

        if dst and signal.category == "network" and port:
            key = str(port)
            entry = profile.destinations.get(dst)
            known_ports: dict[str, Any] = entry.get("ports", {}) if entry else {}
            if known_ports and key not in known_ports:
                # This host has talked to that destination before, but never
                # on this port.
                dest_count = float(entry.get("count", 0.0))
                if dest_count >= self.min_observations:
                    fingerprint = f"port:{src}:{dst}:{port}"
                    if fingerprint not in self._emitted:
                        self._emitted.add(fingerprint)
                        findings.append({
                            "kind": "new_port_for_destination",
                            "severity": Severity.MEDIUM.value,
                            "score": 45.0,
                            "title": f"Unusual port {port} towards known peer {dst}",
                            "description": (
                                f"The host has connected to {dst} {dest_count:.0f} times before, "
                                f"but never on port {port}. A new port towards a familiar peer "
                                f"often indicates a change of tooling or a redirected channel."
                            ),
                            "entities": {"dst_ip": dst, "dst_port": port, "src_ip": src},
                        })

        if dst and signal.category == "network":
            entry = profile.destinations.get(dst)
            count = float(entry.get("count", 0.0)) if entry else 0.0
            if count == 0.0 and profile.destinations:
                fingerprint = f"dest:{src}:{dst}"
                if fingerprint not in self._emitted:
                    self._emitted.add(fingerprint)
                    findings.append({
                        "kind": "new_destination",
                        "severity": Severity.LOW.value,
                        "score": 25.0,
                        "title": f"First-ever connection to {dst}",
                        "description": (
                            f"This host has never contacted {dst} before "
                            f"({len(profile.destinations)} peers are known)."
                        ),
                        "entities": {"dst_ip": dst, "src_ip": src},
                    })

        user = signal.entities.get("user")
        src = signal.entities.get("src_ip")
        if user and src:
            entry = profile.users.get(str(user))
            count = float(entry.get("count", 0.0)) if entry else 0.0
            if count == 0.0 and profile.users:
                fingerprint = f"user:{src}:{user}"
                if fingerprint not in self._emitted:
                    self._emitted.add(fingerprint)
                    findings.append({
                        "kind": "new_user_source",
                        "severity": Severity.MEDIUM.value,
                        "score": 40.0,
                        "title": f"Account '{user}' seen from a new source",
                        "description": (
                            f"The account '{user}' has been observed before, but never from "
                            f"{src}. A new source for a known account is a common sign of "
                            f"credential theft."
                        ),
                        "entities": {"user": user, "src_ip": src},
                    })
        return findings

    # -- reporting ---------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        return {
            "hosts": {
                host: {
                    "destinations": len(profile.destinations),
                    "ports": len(profile.ports),
                    "users": len(profile.users),
                    "processes": len(profile.processes),
                    "updated_at": profile.updated_at,
                }
                for host, profile in self.profiles.items()
            },
            "learning": self.learning,
            "path": str(self.path) if self.path else None,
        }
