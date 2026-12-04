"""Configuration loading for AetherPulse.

Configuration is TOML (stdlib ``tomllib``). Every value has a default, so
the engine runs with an empty config. Environment variables can override any
leaf using the pattern ``AETHERPULSE__SECTION__KEY`` (double underscore).
"""

from __future__ import annotations

import copy
import os
import tomllib
from pathlib import Path
from typing import Any

ENV_PREFIX = "AETHERPULSE__"

DEFAULTS: dict[str, Any] = {
    "core": {
        "data_dir": "~/.local/share/aetherpulse",
        "db_file": "aetherpulse.db",
        "retention_hours": 72,
        "max_db_mb": 128,
        "store_signals": True,
        "store_raw_lines": True,
        # sensor = local agent (default); server = central brain (future)
        "mode": "sensor",
        "agent_id": "",
    },
    "graph": {
        "max_nodes": 12000,
        "max_edges": 40000,
        "ttl_seconds": 7200.0,
    },
    "target": {
        # local | pid:<n> | docker:<name> | podman:<name> | auto | ns:<path>
        "spec": "local",
        "include_host_network": True,
        "container_log_dirs": [],
    },
    "collect": {
        "socket_interval": 2.0,
        "log_interval": 2.0,
        "process_interval": 0.15,
        # The kernel's PID-allocation counter is a cheap "a process was
        # born" signal. Polling it every 10 ms catches processes that
        # live for less than one census interval.
        "pid_trigger": True,
        "pid_trigger_interval": 0.015,
        "pid_trigger_burst_interval": 0.005,
        "journal": True,
        "journal_units": [],
        "log_files": [
            "/var/log/auth.log",
            "/var/log/syslog",
            "/var/log/messages",
            "/var/log/secure",
        ],
        "container_logs": True,
        "resolve_process_owner": True,
        "owner_interval": 30.0,
        "exec_watch": True,
        # The kernel threads are the kernel's own plumbing. They are
        # half of the process events on a busy host and they can never
        # be the source of a user space intrusion, so they are skipped.
        "kernel_threads": False,
        "lineage": True,
        # The escalated inspection: when a rule flags a process, the
        # engine looks inside it - its memory maps, its file descriptors,
        # its environment. It is triggered, never scheduled, so it costs
        # nothing until something is actually suspicious.
        "deep_inspect": True,
        "deep_inspect_severity": "high",
        "deep_inspect_cooldown": 300.0,
        "deep_inspect_max_per_minute": 30,
        # The YARA tier: the binary of a process that was already
        # flagged is matched against the YARA rules. Like the deep
        # inspection it is triggered, never scheduled, and the result
        # is remembered per binary, so the same file is not read twice.
        "yara_enabled": True,
        "yara_max_bytes": 8 * 1024 * 1024,
        "yara_rules_dir": "",
        "yara_severity": "medium",
        "yara_max_scans_per_minute": 30,
        # The scripts a process runs are looked at as well: on a Linux
        # host the usual dropper is a script, and its command line says
        # nothing about what it does.
        "yara_scripts": True,
        "yara_script_max_bytes": 65536,
        "yara_script_max_per_minute": 120,
        "max_lines_per_cycle": 500,
        "max_line_bytes": 4096,
        "ignore_loopback": True,
        # High-fidelity tier - needs CAP_NET_RAW.
        "packet_capture": True,
        "capture_interface": "any",
        "capture_dns_only": False,
        "capture_max_packets_per_cycle": 512,
        # ------------------------------------------------------------------
        # Kernel telemetry / eBPF plane (Phase 1 of the EDR roadmap)
        # When available this becomes the primary process/file/network
        # source. The classic /proc + perf_tracepoint collectors remain
        # as automatic fallback.
        # ------------------------------------------------------------------
        "ebpf": True,
        "ebpf_queue_size": 65536,
        "ebpf_lsm": True,          # in-kernel LSM enforcement hooks
        "ebpf_network": True,      # connect/bind/accept/socket
        "ebpf_file": True,         # openat / unlinkat
        "ebpf_modules": True,      # init_module / finit_module
        "ebpf_ptrace": True,
        "ebpf_fallback": True,     # keep KernelEventCollector + ProcessCollector
    },
    "rules": {
        "enabled": True,
        "disabled": [],
        # Sigma rules: the bundled library and any user directory.
        "sigma_enabled": True,
        "sigma_bundled": True,
        "sigma_paths": [],
        # Falco-style rules: the bundled ruleset and any user directory.
        "falco_enabled": True,
        "falco_bundled": True,
        "falco_paths": [],
        "net_port_scan": {"enabled": True, "threshold_ports": 12, "window": 60.0},
        "net_vertical_scan": {"enabled": True, "threshold_ports": 8, "window": 60.0},
        "net_beacon": {"enabled": True, "min_samples": 4, "jitter": 0.25, "window": 900.0},
        "net_unusual_port": {
            "enabled": True,
            "ports": [4444, 6666, 6667, 9001, 1337, 31337, 50050, 9200, 5985],
        },
        # The ARP rules need the packet tier: without it there is no
        # ARP traffic to look at.
        "net_arp_scan": {"enabled": True, "threshold_targets": 20, "window": 60.0},
        "net_arp_spoof": {"enabled": True},
        "net_exfil_channel": {"enabled": True, "threshold_bytes": 2_000_000},
        "dns_tunnel": {"enabled": True, "min_label_len": 40, "min_entropy": 3.4},
        "auth_brute_force": {"enabled": True, "threshold": 5, "window": 300.0},
        "auth_success_anomaly": {"enabled": True},
        "log_suspicious_command": {"enabled": True},
        # The inspection rules only fire on the escalated tier, so they
        # need the deep inspection to be enabled as well.
        "process_injection": {"enabled": True},
        "process_suspicious_artifacts": {"enabled": True},
        # Payload-tier rules (require raw capture to be effective).
        "dns_txt_exfil": {"enabled": True, "min_bytes": 220},
        "dns_query_anomaly": {"enabled": True, "min_label_len": 50, "min_entropy": 3.6},
        "payload_entropy_exfil": {"enabled": True, "threshold_bytes": 200_000},
        "doh_usage": {"enabled": True},
        "protocol_anomaly": {"enabled": True},
        "dns_rebinding": {"enabled": True},
        "volume_outlier": {"enabled": True},
    },
    "correlate": {
        "window": 900.0,
        "max_incidents": 200,
        "max_alerts_per_incident": 200,
    },
    "alert": {
        "channels": ["stdout"],
        "min_severity": "low",
        "jsonl_path": "",
        "syslog_address": "/dev/log",
        "webhook_url": "",
        "webhook_token": "",
        "webhook_timeout": 5.0,
    },
    "baseline": {
        "enabled": True,
        "learning": True,
        "min_observations": 3,
    },
    # The behavioural graph and the sequence miner: the "reasoning"
    # layer that looks at chains instead of single events.
    "behaviour": {
        "enabled": True,
        "max_nodes": 4000,
        "max_edges": 12000,
        "ttl": 3600.0,
        "max_order": 4,
        "decay": 86400.0,
        "min_surprisal": 4.0,
        "min_samples": 40,
    },
    # The hunts: scheduled SQL queries that raise alerts on a match.
    "hunts": {
        "enabled": True,
        "interval": 300.0,
        "paths": [],
    },
    # The plugin system: directories of Python files that extend the
    # engine with collectors, rules, notifiers and enrichers.
    "plugins": {
        "enabled": True,
        "paths": [],
        "disabled": [],
    },
    # Threat intelligence: local feeds always, remote providers only
    # when they are explicitly enabled and keyed.
    "intel": {
        "enabled": False,
        "feed_paths": [],
        "abuseipdb_enabled": False,
        "abuseipdb_key": "",
        "virustotal_enabled": False,
        "virustotal_key": "",
    },
    # The response playbooks: what the engine does when a rule fires.
    # Off by default - an engine that observes does not act until the
    # analyst says so.
    "response": {
        # alert-only | dry-run | enforce
        "mode": "alert-only",
        "enabled": False,
        # With the dry run on, the actions are described but not done.
        "dry_run": True,
        "quarantine_dir": "",
        "playbook": [],
    },
    "limits": {
        # The engine adapts to this CPU budget so it never becomes the reason
        # the host slows down.
        "cpu_percent_target": 2.0,
        "nice": 10,
        "adaptive_interval": True,
        "max_rss_mb": 256,
    },
    "report": {
        "formats": ["markdown", "json"],
        "output_dir": "~/.local/share/aetherpulse/reports",
        "include_evidence_limit": 20,
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _coerce(text: str) -> Any:
    lowered = text.strip().lower()
    if lowered in {"true", "yes", "on"}:
        return True
    if lowered in {"false", "no", "off"}:
        return False
    if lowered in {"null", "none"}:
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    stripped = text.strip()
    # A JSON list or object is accepted verbatim, so that a path with
    # a comma in it survives the environment.
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            import json
            return json.loads(stripped)
        except ValueError:
            pass
    if "," in text:
        return [part.strip() for part in text.split(",") if part.strip()]
    return text


def _apply_env_overrides(data: dict[str, Any], environ: dict[str, str] | None = None) -> None:
    environ = os.environ if environ is None else environ
    for raw_key, raw_value in environ.items():
        if not raw_key.startswith(ENV_PREFIX):
            continue
        path = [part.lower() for part in raw_key[len(ENV_PREFIX):].split("__") if part]
        if not path:
            continue
        cursor: dict[str, Any] = data
        for part in path[:-1]:
            nxt = cursor.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cursor[part] = nxt
            cursor = nxt
        cursor[path[-1]] = _coerce(raw_value)


class Config:
    """Read-only configuration accessor with dotted-path lookups."""

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self.data = _deep_merge(DEFAULTS, data or {})

    # -- construction ------------------------------------------------------
    @classmethod
    def load(cls, path: str | os.PathLike[str] | None = None) -> Config:
        data: dict[str, Any] = {}
        if path:
            file_path = Path(path).expanduser()
            if file_path.exists():
                with file_path.open("rb") as handle:
                    data = tomllib.load(handle)
        _apply_env_overrides(data)
        return cls(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None = None) -> Config:
        merged = copy.deepcopy(data or {})
        _apply_env_overrides(merged)
        return cls(merged)

    # -- access ------------------------------------------------------------
    def get(self, path: str, default: Any = None) -> Any:
        cursor: Any = self.data
        for part in path.split("."):
            if not isinstance(cursor, dict) or part not in cursor:
                return default
            cursor = cursor[part]
        return cursor

    def section(self, name: str) -> dict[str, Any]:
        value = self.get(name, {})
        return value if isinstance(value, dict) else {}

    def rule(self, name: str) -> dict[str, Any]:
        """Return the configuration block of a single rule."""
        block = self.section("rules").get(name, {})
        return block if isinstance(block, dict) else {}

    def rule_enabled(self, name: str) -> bool:
        if not self.get("rules.enabled", True):
            return False
        disabled = {str(x) for x in self.get("rules.disabled", [])}
        if name in disabled:
            return False
        return bool(self.rule(name).get("enabled", True))

    def path_value(self, name: str, default: str) -> Path:
        raw = str(self.get(name, default))
        return Path(raw).expanduser()

    def to_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self.data)


def default_config_path() -> Path:
    """Conventional user-level config location."""
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".config"
    return root / "aetherpulse" / "config.toml"
