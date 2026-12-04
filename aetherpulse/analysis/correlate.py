"""Correlation and incident timeline construction.

This is the heart of the project's promise: turning a pile of independent
signals and alerts into one narrative that answers three questions:

* **Source** - who or what started the behaviour, and from where.
* **Path** - how it moved: which processes, hosts and channels it used.
* **Result** - what it achieved: access gained, data staged, impact created.

Alerts are grouped into incidents by shared entities (source IP, process,
target host) within a time window, then ordered into a staged timeline.
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..core.models import Alert, Incident, Severity, Stage, TimelineEntry, stable_id
from ..response.story import StoryBuilder

STAGE_ORDER = {Stage.SOURCE: 0, Stage.PATH: 1, Stage.RESULT: 2, Stage.CONTEXT: 3}
STAGE_LABEL = {
    Stage.SOURCE: "Source",
    Stage.PATH: "Path",
    Stage.RESULT: "Result",
    Stage.CONTEXT: "Context",
}


def _entity_keys(alert: Alert) -> list[tuple[str, str]]:
    """Correlation keys for an alert, most specific first."""
    keys: list[tuple[str, str]] = []
    entities = alert.entities
    src_ip = entities.get("src_ip")
    dst_ip = entities.get("dst_ip")
    pid = entities.get("pid")
    process = entities.get("process")
    user = entities.get("user")

    if src_ip:
        keys.append(("src_ip", str(src_ip)))
    if dst_ip:
        keys.append(("dst_ip", str(dst_ip)))
    if pid:
        keys.append(("pid", str(pid)))
    if process:
        keys.append(("process", str(process)))
    if user:
        keys.append(("user", str(user)))
    if not keys:
        keys.append(("host", entities.get("host", "unknown")))
    return keys


@dataclass(slots=True)
class _Bucket:
    alerts: list[Alert] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    keys: set[tuple[str, str]] = field(default_factory=set)
    incident_id: str = ""


class Correlator:
    """Groups alerts into incidents and builds their timelines."""

    def __init__(self, *, window: float = 900.0, max_incidents: int = 200,
                 max_alerts_per_incident: int = 200) -> None:
        self.window = window
        self.max_incidents = max_incidents
        self.max_alerts_per_incident = max_alerts_per_incident
        self._buckets: dict[tuple[str, str], _Bucket] = {}
        self._incidents: dict[str, Incident] = {}
        self._order: list[str] = []

    # -- ingest ------------------------------------------------------------
    def add_alert(self, alert: Alert) -> Incident | None:
        """Insert an alert; returns the affected incident if one changed."""
        incident = self._locate(alert)
        if incident is None:
            return None
        bucket = self._bucket_for_incident(incident.id)
        if bucket is None:
            return None
        bucket.alerts.append(alert)
        bucket.last_seen = max(bucket.last_seen, alert.ts)
        if len(bucket.alerts) > self.max_alerts_per_incident:
            bucket.alerts.pop(0)
        self._rebuild(incident, bucket)
        return incident

    def _bucket_for_incident(self, incident_id: str) -> _Bucket | None:
        for bucket in self._buckets.values():
            if bucket.incident_id == incident_id:
                return bucket
        return None

    def _locate(self, alert: Alert) -> Incident | None:
        for key in _entity_keys(alert):
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _Bucket(first_seen=alert.ts, last_seen=alert.ts)
                self._buckets[key] = bucket
            if alert.ts - bucket.last_seen <= self.window:
                bucket.keys.add(key)
                incident_id = bucket.incident_id or self._incident_id(bucket)
                bucket.incident_id = incident_id
                incident = self._incidents.get(incident_id)
                if incident is None:
                    incident = Incident(
                        id=incident_id,
                        title=self._title_for(bucket),
                        severity=alert.severity,
                        score=alert.score,
                        first_seen=bucket.first_seen,
                        last_seen=bucket.last_seen,
                    )
                    self._incidents[incident_id] = incident
                    self._order.append(incident_id)
                else:
                    # A shared key may pull this alert into an existing
                    # incident; keep both buckets pointing at it.
                    bucket.incident_id = incident_id
                return incident
            # stale bucket - expire it
            self._buckets.pop(key, None)
        # no existing bucket: create a fresh one keyed on the first entity
        key = _entity_keys(alert)[0]
        bucket = _Bucket(first_seen=alert.ts, last_seen=alert.ts, keys={key})
        incident_id = self._incident_id(bucket)
        bucket.incident_id = incident_id
        self._buckets[key] = bucket
        incident = Incident(
            id=incident_id,
            title=self._title_for(bucket),
            severity=alert.severity,
            score=alert.score,
            first_seen=alert.first_seen,
            last_seen=alert.last_seen,
        )
        self._incidents[incident_id] = incident
        self._order.append(incident_id)
        self._evict_if_needed()
        return incident

    def _incident_id(self, bucket: _Bucket) -> str:
        primary = sorted(bucket.keys)[0] if bucket.keys else ("unknown", "")
        return stable_id(primary[0], primary[1], int(bucket.first_seen // self.window))

    def _title_for(self, bucket: _Bucket) -> str:
        entities = bucket.alerts[0].entities if bucket.alerts else {}
        src = entities.get("src_ip") or entities.get("process") or entities.get("user") or "unknown"
        dst = entities.get("dst_ip")
        target = f" -> {dst}" if dst else ""
        return f"Behavioural incident involving {src}{target}"

    def _evict_if_needed(self) -> None:
        while len(self._order) > self.max_incidents:
            oldest = self._order.pop(0)
            incident = self._incidents.pop(oldest, None)
            if incident:
                for key in list(self._buckets):
                    if self._buckets[key].last_seen == incident.last_seen:
                        self._buckets.pop(key, None)

    # -- build -------------------------------------------------------------
    def _rebuild(self, incident: Incident, bucket: _Bucket) -> None:
        alerts = sorted(bucket.alerts, key=lambda a: a.ts)
        incident.alerts = alerts
        incident.first_seen = min(a.ts for a in alerts)
        incident.last_seen = max(a.ts for a in alerts)
        incident.severity = Severity.highest(a.severity for a in alerts)
        incident.score = min(100.0, sum(a.score for a in alerts))
        incident.entities = self._merge_entities(alerts)
        incident.timeline = self._build_timeline(alerts)
        # The attack story is the narrative form of the same data: it
        # adds the kill-chain staging and the causal links between the
        # steps.
        story = StoryBuilder().build(incident)
        incident.story = story.to_dict()
        incident.summary = story.narrative or self._summarise(incident)

    @staticmethod
    def _merge_entities(alerts: list[Alert]) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for alert in alerts:
            for key, value in alert.entities.items():
                if value in (None, "", 0):
                    continue
                current = merged.get(key)
                if current is None:
                    merged[key] = value
                elif isinstance(current, list) and value not in current:
                    current.append(value)
                elif current != value and not isinstance(current, list):
                    merged[key] = [current, value]
        return merged

    def _build_timeline(self, alerts: list[Alert]) -> list[TimelineEntry]:
        """Build the staged narrative: source -> path -> result."""
        entries: list[TimelineEntry] = []
        for alert in alerts:
            entries.append(TimelineEntry(
                ts=alert.ts,
                stage=alert.stage,
                title=alert.title,
                description=alert.description,
                actor=self._actor_for(alert),
                entities=dict(alert.entities),
                evidence=list(alert.evidence),
                alert_refs=[alert.id],
            ))
        # Order by time but keep the narrative readable: primary stage first.
        entries.sort(key=lambda e: (e.ts, STAGE_ORDER.get(e.stage, 3)))
        return entries

    @staticmethod
    def _actor_for(alert: Alert) -> str:
        entities = alert.entities
        parts: list[str] = []
        if entities.get("src_ip"):
            parts.append(str(entities["src_ip"]))
        if entities.get("process"):
            parts.append(f"{entities['process']}({entities.get('pid', '?')})")
        elif entities.get("pid"):
            parts.append(f"pid:{entities['pid']}")
        if entities.get("user"):
            parts.append(f"user:{entities['user']}")
        return " ".join(parts) or "unknown"

    def _summarise(self, incident: Incident) -> str:
        by_stage: dict[Stage, list[Alert]] = defaultdict(list)
        for alert in incident.alerts:
            by_stage[alert.stage].append(alert)
        sentences: list[str] = []
        for stage in (Stage.SOURCE, Stage.PATH, Stage.RESULT):
            group = by_stage.get(stage)
            if not group:
                continue
            sentences.append(
                f"{STAGE_LABEL[stage]}: {group[0].title} "
                f"(+{len(group) - 1} more)"
            )
        if not sentences:
            return "No alerts recorded."
        return " | ".join(sentences)

    # -- output ------------------------------------------------------------
    def incidents(self) -> list[Incident]:
        return [self._incidents[i] for i in self._order if i in self._incidents]

    def open_incidents(self) -> list[Incident]:
        cutoff = time.time() - self.window
        return [i for i in self.incidents() if i.last_seen >= cutoff]

    def get(self, incident_id: str) -> Incident | None:
        return self._incidents.get(incident_id)

    def close_stale(self) -> list[Incident]:
        """Mark incidents that exceeded the correlation window as resolved."""
        cutoff = time.time() - self.window
        closed: list[Incident] = []
        for incident in self.incidents():
            if incident.status == "open" and incident.last_seen < cutoff:
                incident.status = "resolved"
                closed.append(incident)
        return closed

    def reset(self) -> None:
        self._buckets.clear()
        self._incidents.clear()
        self._order.clear()
