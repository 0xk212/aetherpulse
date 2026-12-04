"""The attack story generator and the causal timeline.

A timeline is a list of events. A *story* is an explanation: it says
what the attacker did, in order, and why each step matters. This module
builds that story from the alerts of an incident using three ideas that
the strongest tools share:

* **kill chain staging** - every alert is mapped onto a stage of the
  intrusion, and the stages that are present tell the shape of the
  attack;
* **causal edges** - steps are linked when they share a process, a
  host, an account or an address, and the link carries a confidence
  score, so the timeline is a graph and not just a list;
* **narrative synthesis** - the stages are rendered into prose in the
  order they happened, with the evidence that supports each sentence.

The result is what an analyst reads first: three or four sentences that
say what happened, plus the machine-readable causal graph behind them.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..core.models import Alert, Incident, Severity, Stage

# --------------------------------------------------------------------------
# kill chain
# --------------------------------------------------------------------------
#: The Lockheed Martin kill chain, adapted to what a behavioural engine
#: can actually observe on a single host.
KILL_CHAIN: dict[str, dict[str, Any]] = {
    "reconnaissance": {
        "order": 1,
        "label": "Reconnaissance",
        "description": "The attacker learned what is on the host.",
        "techniques": ("T1046", "T1082", "T1083", "T1016", "T1018"),
    },
    "weaponization": {
        "order": 2,
        "label": "Weaponisation",
        "description": "The attacker prepared a payload.",
        "techniques": ("T1027", "T1105", "T1027.002", "T1140"),
    },
    "delivery": {
        "order": 3,
        "label": "Delivery",
        "description": "The payload was brought onto the host.",
        "techniques": ("T1105", "T1571", "T1190", "T1566"),
    },
    "exploitation": {
        "order": 4,
        "label": "Exploitation",
        "description": "The payload was executed or exploited something.",
        "techniques": ("T1059", "T1204", "T1190", "T1055"),
    },
    "installation": {
        "order": 5,
        "label": "Installation",
        "description": "Persistence was established on the host.",
        "techniques": ("T1053", "T1543", "T1547", "T1546", "T1574"),
    },
    "command_and_control": {
        "order": 6,
        "label": "Command and control",
        "description": "The attacker opened a channel back to their infrastructure.",
        "techniques": ("T1571", "T1090", "T1105", "T1071"),
    },
    "actions_on_objectives": {
        "order": 7,
        "label": "Actions on objectives",
        "description": "Data was collected, staged or exfiltrated.",
        "techniques": ("T1005", "T1041", "T1530", "T1560"),
    },
    "credential_access": {
        "order": 8,
        "label": "Credential access",
        "description": "Credentials were collected.",
        "techniques": ("T1552", "T1003", "T1110"),
    },
    "persistence": {
        "order": 9,
        "label": "Persistence",
        "description": "The foothold was made durable.",
        "techniques": ("T1053", "T1543", "T1547"),
    },
    "privilege_escalation": {
        "order": 10,
        "label": "Privilege escalation",
        "description": "More privileges were obtained.",
        "techniques": ("T1548", "T1610", "T1068"),
    },
    "defense_evasion": {
        "order": 11,
        "label": "Defence evasion",
        "description": "The attacker hid their tracks.",
        "techniques": ("T1070", "T1027", "T1036", "T1218"),
    },
    "exfiltration": {
        "order": 12,
        "label": "Exfiltration",
        "description": "Data left the host.",
        "techniques": ("T1041", "T1567", "T1048"),
    },
    "impact": {
        "order": 13,
        "label": "Impact",
        "description": "The host or the data was damaged.",
        "techniques": ("T1496", "T1485", "T1486", "T1491"),
    },
}

#: The fallback stages, used when no technique matches.
STAGE_TO_CHAIN = {
    Stage.SOURCE: "reconnaissance",
    Stage.PATH: "exploitation",
    Stage.RESULT: "actions_on_objectives",
    Stage.CONTEXT: "reconnaissance",
}

#: The verbs that describe each stage in the generated prose.
STAGE_VERB = {
    "reconnaissance": "discovered",
    "weaponization": "prepared a payload",
    "delivery": "delivered a payload",
    "exploitation": "executed code",
    "installation": "installed a persistent foothold",
    "command_and_control": "opened a command and control channel",
    "actions_on_objectives": "acted on its objectives",
    "credential_access": "collected credentials",
    "persistence": "established persistence",
    "privilege_escalation": "escalated privileges",
    "defense_evasion": "evaded the defences",
    "exfiltration": "exfiltrated data",
    "impact": "caused impact",
}


@dataclass(slots=True)
class CausalEdge:
    """A link between two timeline steps."""

    src: int
    dst: int
    reason: str
    confidence: float
    kind: str = "temporal"

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "reason": self.reason,
            "confidence": round(self.confidence, 3),
            "kind": self.kind,
        }


@dataclass(slots=True)
class StoryStep:
    """One step of the attack story."""

    ordinal: int
    ts: float
    stage: str
    label: str
    action: str
    detail: str
    actor: str
    severity: Severity
    techniques: list[str] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    confidence: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "ts": self.ts,
            "stage": self.stage,
            "label": self.label,
            "action": self.action,
            "detail": self.detail,
            "actor": self.actor,
            "severity": self.severity.value,
            "techniques": list(self.techniques),
            "alert_ids": list(self.alert_ids),
            "confidence": round(self.confidence, 3),
        }


@dataclass(slots=True)
class AttackStory:
    """The generated narrative of an incident."""

    incident_id: str
    title: str
    narrative: str
    steps: list[StoryStep] = field(default_factory=list)
    edges: list[CausalEdge] = field(default_factory=list)
    stages: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    confidence: float = 0.0
    first_seen: float = 0.0
    last_seen: float = 0.0
    actors: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "narrative": self.narrative,
            "steps": [step.to_dict() for step in self.steps],
            "edges": [edge.to_dict() for edge in self.edges],
            "stages": list(self.stages),
            "techniques": list(self.techniques),
            "confidence": round(self.confidence, 3),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration": round(self.duration, 3),
            "actors": list(self.actors),
            "targets": list(self.targets),
        }

    def to_markdown(self) -> str:
        """A readable report of the story."""
        lines = [f"# Attack story — {self.title}", ""]
        lines.append(f"Incident `{self.incident_id}` · "
                     f"confidence {self.confidence:.0%} · "
                     f"{len(self.steps)} steps · {self.duration:.0f}s")
        lines.append("")
        lines.append(self.narrative)
        lines.append("")
        lines.append("## The steps")
        for step in self.steps:
            stamp = time.strftime("%Y-%m-%d %H:%M:%S",
                                  time.localtime(step.ts))
            lines.append(f"### {step.ordinal}. {step.label} — {stamp}")
            lines.append(f"- **Actor**: {step.actor}")
            lines.append(f"- **Action**: {step.action}")
            lines.append(f"- **Detail**: {step.detail}")
            if step.techniques:
                lines.append(f"- **MITRE**: {', '.join(step.techniques)}")
            lines.append("")
        if self.edges:
            lines.append("## Causal links")
            for edge in self.edges:
                lines.append(f"- step {edge.src + 1} → step {edge.dst + 1}: "
                             f"{edge.reason} (confidence {edge.confidence:.0%})")
            lines.append("")
        if self.techniques:
            lines.append("## Techniques observed")
            lines.append(", ".join(self.techniques))
        return "\n".join(lines)


# --------------------------------------------------------------------------
# the generator
# --------------------------------------------------------------------------
def _techniques_for(alert: Alert) -> list[str]:
    return [technique.upper() for technique in alert.mitre if technique]


def _stage_for(alert: Alert) -> str:
    """The kill chain stage of an alert."""
    techniques = _techniques_for(alert)
    for technique in techniques:
        for name, meta in KILL_CHAIN.items():
            if technique in meta["techniques"]:
                return name
    return STAGE_TO_CHAIN.get(alert.stage, "exploitation")


def _entity_keys(alert: Alert) -> dict[str, str]:
    entities = alert.entities
    keys: dict[str, str] = {}
    for name in ("pid", "process", "user", "src_ip", "dst_ip", "host",
                 "parent_process", "cmdline"):
        value = entities.get(name)
        if value not in (None, "", 0):
            keys[name] = str(value)
    return keys


class StoryBuilder:
    """Turns the alerts of an incident into a story."""

    def __init__(self, *, max_steps: int = 40,
                 causal_window: float = 900.0) -> None:
        self.max_steps = max_steps
        self.causal_window = causal_window

    def build(self, incident: Incident) -> AttackStory:
        alerts = sorted(incident.alerts, key=lambda alert: alert.ts)
        if not alerts:
            return AttackStory(
                incident_id=incident.id,
                title=incident.title,
                narrative="No alerts were recorded for this incident.",
                first_seen=incident.first_seen,
                last_seen=incident.last_seen,
            )
        steps = self._steps(alerts)
        edges = self._edges(steps, alerts)
        stages = self._stages(steps)
        techniques = sorted({technique for step in steps
                             for technique in step.techniques})
        narrative = self._narrative(incident, steps, stages, edges)
        confidence = self._confidence(steps, edges)
        actors = self._collect(steps, "actor")
        targets = self._collect(steps, "target")
        return AttackStory(
            incident_id=incident.id,
            title=incident.title,
            narrative=narrative,
            steps=steps,
            edges=edges,
            stages=stages,
            techniques=techniques,
            confidence=confidence,
            first_seen=incident.first_seen,
            last_seen=incident.last_seen,
            actors=actors,
            targets=targets,
        )

    # -- steps -------------------------------------------------------------
    def _steps(self, alerts: list[Alert]) -> list[StoryStep]:
        steps: list[StoryStep] = []
        for alert in alerts[: self.max_steps]:
            stage = _stage_for(alert)
            meta = KILL_CHAIN.get(stage, {})
            entities = alert.entities
            process = entities.get("process")
            pid = entities.get("pid")
            actor = self._actor(alert)
            action = STAGE_VERB.get(stage, "triggered a detection")
            detail = alert.title
            if process:
                detail = f"{alert.title} ({process}"
                if pid:
                    detail += f", pid {pid}"
                detail += ")"
            steps.append(StoryStep(
                ordinal=len(steps),
                ts=alert.ts,
                stage=stage,
                label=meta.get("label", stage.replace("_", " ").title()),
                action=action,
                detail=detail,
                actor=actor,
                severity=alert.severity,
                techniques=_techniques_for(alert),
                alert_ids=[alert.id],
                evidence=list(alert.evidence),
            ))
        return steps

    @staticmethod
    def _actor(alert: Alert) -> str:
        entities = alert.entities
        parts: list[str] = []
        if entities.get("src_ip"):
            parts.append(str(entities["src_ip"]))
        if entities.get("user"):
            parts.append(f"user {entities['user']}")
        if entities.get("process"):
            parts.append(f"{entities['process']}({entities.get('pid', '?')})")
        elif entities.get("pid"):
            parts.append(f"pid {entities['pid']}")
        return " / ".join(parts) or "unknown"

    # -- causal edges ------------------------------------------------------
    def _edges(self, steps: list[StoryStep],
               alerts: list[Alert]) -> list[CausalEdge]:
        """Link the steps that share an actor, with a confidence score."""
        edges: list[CausalEdge] = []
        keys = [_entity_keys(alert) for alert in alerts[: len(steps)]]
        for index, step in enumerate(steps):
            for previous in range(index):
                if step.ts - steps[previous].ts > self.causal_window:
                    break
                shared = self._shared(keys[previous], keys[index])
                if not shared:
                    continue
                reason, confidence = shared
                edges.append(CausalEdge(
                    src=previous, dst=index, reason=reason,
                    confidence=confidence,
                    kind="entity" if confidence >= 0.7 else "temporal",
                ))
                # One link per destination is enough to keep the graph
                # readable; the strongest one wins.
                break
        return edges

    @staticmethod
    def _shared(before: dict[str, str], after: dict[str, str]) -> tuple[str, float] | None:
        if before.get("pid") and before.get("pid") == after.get("pid"):
            return ("the same process continued", 0.95)
        if before.get("process") and before.get("process") == after.get("process"):
            return ("the same program was involved", 0.75)
        if before.get("src_ip") and before.get("src_ip") == after.get("src_ip"):
            return ("the same source address", 0.8)
        if before.get("dst_ip") and before.get("dst_ip") == after.get("dst_ip"):
            return ("the same destination", 0.8)
        if before.get("user") and before.get("user") == after.get("user"):
            return ("the same account", 0.55)
        if before.get("host") and before.get("host") == after.get("host"):
            return ("the same host", 0.4)
        return None

    # -- narrative ---------------------------------------------------------
    @staticmethod
    def _stages(steps: list[StoryStep]) -> list[str]:
        seen: list[str] = []
        for step in steps:
            if step.stage not in seen:
                seen.append(step.stage)
        seen.sort(key=lambda name: KILL_CHAIN.get(name, {}).get("order", 99))
        return seen

    def _narrative(self, incident: Incident, steps: list[StoryStep],
                   stages: list[str], edges: list[CausalEdge]) -> str:
        """Compose the prose."""
        if not steps:
            return "No alerts were recorded for this incident."
        opening = self._opening(incident, steps)
        body_parts: list[str] = []
        for step in steps[:8]:
            sentence = f"It then {step.action}"
            if step.actor and step.actor != "unknown":
                sentence += f" as {step.actor}"
            sentence += f" — {step.detail}."
            body_parts.append(sentence)
        closing = self._closing(incident, steps, stages)
        paragraphs = [opening, " ".join(body_parts)]
        if closing:
            paragraphs.append(closing)
        return "\n\n".join(paragraphs)

    @staticmethod
    def _opening(incident: Incident, steps: list[StoryStep]) -> str:
        first = steps[0]
        severity = incident.severity.value.upper()
        entities = incident.entities
        source = entities.get("src_ip")
        user = entities.get("user")
        duration = max(0.0, incident.last_seen - incident.first_seen)
        who = []
        if source:
            who.append(f"from {source}")
        if user:
            who.append(f"as {user}")
        origin = (" " + " ".join(who)) if who else ""
        return (
            f"A {severity} incident was detected{origin}. "
            f"The first sign was {first.label.lower()}: {first.detail}. "
            f"The activity lasted about {duration:.0f} seconds and produced "
            f"{len(steps)} correlated detections."
        )

    @staticmethod
    def _closing(incident: Incident, steps: list[StoryStep],
                 stages: list[str]) -> str:
        if not stages:
            return ""
        labels = [KILL_CHAIN.get(stage, {}).get("label", stage)
                  for stage in stages]
        techniques = sorted({technique for step in steps
                             for technique in step.techniques})
        text = (f"The observed chain covers the kill-chain stages: "
                f"{', '.join(labels)}.")
        if techniques:
            text += (f" The MITRE ATT&CK techniques involved are "
                     f"{', '.join(techniques)}.")
        recommendations = {step.detail for step in steps}
        if recommendations:
            text += (f" The incident is currently {incident.status}; "
                     f"the earliest evidence should be preserved first.")
        return text

    # -- scoring -----------------------------------------------------------
    @staticmethod
    def _confidence(steps: list[StoryStep], edges: list[CausalEdge]) -> float:
        """How much of the story is backed by explicit links."""
        if not steps:
            return 0.0
        linked = len({edge.dst for edge in edges})
        coverage = linked / len(steps)
        technique_coverage = sum(
            1 for step in steps if step.techniques) / len(steps)
        density = min(1.0, len(edges) / max(1, len(steps)))
        return min(1.0, 0.45 * coverage + 0.35 * technique_coverage
                   + 0.20 * density)

    @staticmethod
    def _collect(steps: list[StoryStep], kind: str) -> list[str]:
        found: list[str] = []
        for step in steps:
            value = step.actor if kind == "actor" else ""
            if value and value != "unknown" and value not in found:
                found.append(value)
        return found[:12]


def build_story(incident: Incident) -> AttackStory:
    """Convenience wrapper around :class:`StoryBuilder`."""
    return StoryBuilder().build(incident)
