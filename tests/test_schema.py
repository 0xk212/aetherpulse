"""Tests for the canonical event schema and entity identities."""

from __future__ import annotations

from aetherpulse.core.models import Severity, Signal, Stage
from aetherpulse.core.schema import (
    EntityKind,
    file_entity_id,
    process_entity_id,
    signal_to_event,
    socket_entity_id,
    user_entity_id,
)


def test_process_identity_is_stable_and_boot_scoped() -> None:
    first = process_entity_id(1234, 42, boot="boot-a")
    second = process_entity_id(1234, 42, boot="boot-a")
    other_boot = process_entity_id(1234, 42, boot="boot-b")
    assert first == second
    assert first != other_boot
    assert first == "proc:boot-a:1234:42"


def test_file_socket_and_user_identities() -> None:
    assert file_entity_id(dev=8, inode=99) == "file:8:99"
    assert file_entity_id(path="/etc/passwd").startswith("file:path:")
    assert socket_entity_id("tcp", "10.0.0.1", 5000, "10.0.0.2", 443) == (
        "sock:tcp:10.0.0.1:5000->10.0.0.2:443"
    )
    assert user_entity_id(uid=0, name="root") == "user:root"
    assert user_entity_id(uid=1000) == "uid:1000"


def test_signal_to_event_creates_entity_refs() -> None:
    signal = Signal(
        ts=100.0,
        collector="test",
        host="host-a",
        category="network",
        action="flow_new",
        severity_hint=Severity.MEDIUM,
        stage_hint=Stage.SOURCE,
        entities={
            "pid": 4242,
            "ppid": 1,
            "process": "curl",
            "uid": 1000,
            "src_ip": "10.0.0.5",
            "dst_ip": "198.51.100.23",
            "dst_port": 443,
            "proto": "tcp",
        },
        raw="connect 198.51.100.23:443",
    )
    event = signal_to_event(signal, boot="boot-a")
    kinds = {ref.kind for ref in event.entity_refs}
    assert EntityKind.PROCESS in kinds
    assert EntityKind.SOCKET in kinds
    assert EntityKind.USER in kinds
    assert EntityKind.HOST in kinds
    assert event.actor_process_id() == process_entity_id(4242, 0, boot="boot-a")
    assert event.boot == "boot-a"
    assert event.to_dict()["category"] == "network"


def test_signal_to_event_rejects_other_types() -> None:
    try:
        signal_to_event({"not": "a signal"})
    except TypeError:
        return
    raise AssertionError("signal_to_event must reject non-Signal values")
