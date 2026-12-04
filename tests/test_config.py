"""Tests for configuration loading, merging and environment overrides."""

from __future__ import annotations

from aetherpulse.core.config import DEFAULTS, Config, _deep_merge


def test_defaults_are_safe() -> None:
    config = Config()
    assert config.get("core.mode") == "sensor"
    assert config.get("response.enabled") is False
    assert config.get("response.mode") == "alert-only"
    assert config.get("response.dry_run") is True
    assert config.get("limits.cpu_percent_target") == 2.0


def test_response_section_is_not_shadowed() -> None:
    response = Config().section("response")
    assert set(response) >= {"mode", "enabled", "dry_run", "quarantine_dir", "playbook"}


def test_deep_merge_does_not_mutate_inputs() -> None:
    base = {"a": {"b": 1, "c": 2}}
    override = {"a": {"b": 9}}
    merged = _deep_merge(base, override)
    assert merged == {"a": {"b": 9, "c": 2}}
    assert base == {"a": {"b": 1, "c": 2}}


def test_environment_override(monkeypatch) -> None:
    monkeypatch.setenv("AETHERPULSE__CORE__DATA_DIR", "/tmp/aetherpulse-test")
    monkeypatch.setenv("AETHERPULSE__COLLECT__EBPF", "false")
    config = Config.from_dict({})
    assert config.get("core.data_dir") == "/tmp/aetherpulse-test"
    assert config.get("collect.ebpf") is False


def test_rule_enabled_respects_global_and_local_switches() -> None:
    config = Config.from_dict({"rules": {"disabled": ["net_beacon"]}})
    assert config.rule_enabled("net_port_scan") is True
    assert config.rule_enabled("net_beacon") is False

    disabled = Config.from_dict({"rules": {"enabled": False}})
    assert disabled.rule_enabled("net_port_scan") is False


def test_defaults_are_not_mutated_by_from_dict() -> None:
    snapshot = repr(DEFAULTS)
    Config.from_dict({"core": {"data_dir": "/tmp/x"}})
    assert repr(DEFAULTS) == snapshot
