"""Tests for the data model and JSON-friendly serialisation."""

from __future__ import annotations

import json

from aetherpulse.core.models import (
    Alert,
    Incident,
    Severity,
    Signal,
    Stage,
    stable_id,
)


def _signal() -> Signal:
    return Signal(
        ts=1.0,
        collector="test",
        host="host-a",
        category="process",
        action="process_exec",
        entities={"pid": 10, "process": "bash"},
        raw="exec bash",
    )


def test_stable_id_is_deterministic() -> None:
    assert stable_id("a", 1, "b") == stable_id("a", 1, "b")
    assert stable_id("a", 1) != stable_id("a", 2)


def test_signal_is_json_serialisable_and_deterministic() -> None:
    signal = _signal()
    encoded = json.dumps(signal.to_dict())
    assert "process_exec" in encoded
    assert signal.to_dict()["id"] == _signal().to_dict()["id"]


def test_alert_and_incident_serialise_to_json() -> None:
    signal = _signal()
    alert = Alert(
        rule="demo",
        title="Demo alert",
        description="A demo detection.",
        severity=Severity.HIGH,
        ts=signal.ts,
        stage=Stage.PATH,
        entities=signal.entities,
        evidence=[{"kind": "signal", "id": signal.id}],
        mitre=["T1059"],
    )
    incident = Incident(
        id="inc-1",
        title="Demo incident",
        severity=Severity.HIGH,
        score=7.5,
        first_seen=1.0,
        last_seen=2.0,
        summary="A demo incident.",
        alerts=[alert],
    )
    payload = incident.to_dict()
    json.dumps(payload)
    assert payload["severity"] == "high"
    assert payload["alerts"][0]["rule"] == "demo"
    assert payload["story"] == {}
