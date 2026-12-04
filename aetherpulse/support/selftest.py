"""Self-test: synthetic attack scenarios exercised end to end.

The self-test injects realistic signals into the engine's pipeline and
asserts that the expected detections fire and that a coherent incident
timeline is produced. It needs no privileges and no network access, so it
can be used as an acceptance check on any machine.
"""

from __future__ import annotations

import time
from typing import Any

from ..analysis.correlate import Correlator
from ..core.models import Severity, Signal, Stage
from ..detection.rules import RuleContext, build_rules


def _signal(ts: float, **kwargs: Any) -> Signal:
    base = {
        "ts": ts, "collector": "test", "host": "test-host",
        "category": "network", "action": "flow_new",
    }
    base.update(kwargs)
    return Signal(**base)


def scenario_port_scan(rules, base: float) -> list:
    """Horizontal port scan against a single target."""
    alerts = []
    for i in range(20):
        signal = _signal(
            base + i * 0.2,
            entities={
                "src_ip": "10.0.0.5", "src_port": 40000 + i,
                "dst_ip": "10.0.0.99", "dst_port": 1000 + i * 7,
                "proto": "tcp", "state": "SYN_SENT", "pid": 4242, "process": "nmap",
            },
            raw=f"tcp 10.0.0.5 -> 10.0.0.99:{1000 + i * 7}",
        )
        for rule in rules:
            alert = rule.evaluate(signal)
            if alert:
                alerts.append(alert)
    return alerts


def scenario_brute_force(rules, base: float) -> list:
    """Repeated SSH authentication failures."""
    alerts = []
    for i in range(9):
        signal = _signal(
            base + i * 1.5,
            collector="log.journal", category="log", action="auth_fail",
            stage_hint=Stage.SOURCE, severity_hint=Severity.LOW,
            entities={"src_ip": "203.0.113.77", "user": "admin"},
            raw=f"Failed password for admin from 203.0.113.77 port {40000+i} ssh2",
        )
        for rule in rules:
            alert = rule.evaluate(signal)
            if alert:
                alerts.append(alert)
    return alerts


def scenario_beacon(rules, base: float) -> list:
    """Periodic C2 heartbeat."""
    alerts = []
    for i in range(8):
        signal = _signal(
            base + i * 60.0,
            entities={
                "src_ip": "10.0.0.5", "src_port": 51000,
                "dst_ip": "198.51.100.23", "dst_port": 443,
                "proto": "tcp", "state": "ESTABLISHED", "pid": 1337, "process": "curl",
            },
            raw="tcp 10.0.0.5 -> 198.51.100.23:443",
        )
        for rule in rules:
            alert = rule.evaluate(signal)
            if alert:
                alerts.append(alert)
    return alerts


def scenario_dns_tunnel(rules, base: float) -> list:
    """Data exfiltration over DNS."""
    alerts = []
    for i in range(6):
        domain = ("a1b2c3d4e5f6" * 5) + f"{i:04d}.tunnel.evil.example"
        signal = _signal(
            base + i * 3.0,
            category="dns", action="dns_query",
            entities={"src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "dst_port": 53,
                      "domain": domain, "dns_query": domain, "pid": 1337},
            raw=f"query {domain}",
        )
        for rule in rules:
            alert = rule.evaluate(signal)
            if alert:
                alerts.append(alert)
    return alerts


def scenario_auth_success_after_failures(rules, base: float) -> list:
    """A successful root login right after repeated failures."""
    alerts = []
    for i in range(6):
        signal = _signal(
            base + i,
            collector="log.journal", category="log", action="auth_fail",
            entities={"src_ip": "203.0.113.77", "user": "root"},
            raw="Failed password for root from 203.0.113.77",
        )
        for rule in rules:
            alerts.extend(filter(None, [rule.evaluate(signal)]))
    success = _signal(
        base + 10,
        collector="log.journal", category="log", action="auth_success",
        entities={"src_ip": "203.0.113.77", "user": "root"},
        raw="Accepted password for root from 203.0.113.77",
    )
    for rule in rules:
        alerts.extend(filter(None, [rule.evaluate(success)]))
    return alerts


SCENARIOS = {
    "port_scan": scenario_port_scan,
    "brute_force": scenario_brute_force,
    "beacon": scenario_beacon,
    "dns_tunnel": scenario_dns_tunnel,
    "auth_success": scenario_auth_success_after_failures,
}

EXPECTED_RULES = {
    "port_scan": "net_port_scan",
    "brute_force": "auth_brute_force",
    "beacon": "net_beacon",
    "dns_tunnel": "dns_tunnel",
    "auth_success": "auth_success_anomaly",
}


def run_selftest(*, verbose: bool = True) -> int:
    from ..core.config import Config

    config = Config.from_dict({
        "rules": {
            "net_port_scan": {"enabled": True, "threshold_ports": 12, "window": 60.0},
            "net_beacon": {"enabled": True, "min_samples": 4, "jitter": 0.25},
            "dns_tunnel": {"enabled": True, "min_label_len": 40, "min_entropy": 3.4},
            "auth_brute_force": {"enabled": True, "threshold": 5, "window": 300.0},
        }
    })
    context = RuleContext(host="test-host", config=config)
    build_rules(context)
    correlator = Correlator(window=900.0)

    base = time.time()
    failures = 0
    total_alerts = 0

    if verbose:
        print("── AetherPulse self-test ──────────────────────")
        print()

    for name, scenario in SCENARIOS.items():
        scenario_rules = build_rules(RuleContext(host="test-host", config=config))
        alerts = scenario(scenario_rules, base)
        total_alerts += len(alerts)
        expected = EXPECTED_RULES[name]
        hit = [a for a in alerts if a.rule == expected]
        status = "PASS" if hit else "FAIL"
        if not hit:
            failures += 1
        if verbose:
            print(f"[{status}] {name:<16} expected={expected:<22} alerts={len(alerts)}")
            for alert in alerts[:2]:
                print(f"         └─ {alert.severity.value:<8} {alert.title}")
        for alert in alerts:
            correlator.add_alert(alert)

    incidents = correlator.incidents()
    timeline_entries = sum(len(i.timeline) for i in incidents)
    if verbose:
        print()
        print(f"incidents built   : {len(incidents)}")
        print(f"timeline entries  : {timeline_entries}")
        for incident in incidents:
            stages = sorted({e.stage.value for e in incident.timeline})
            print(f"  [{incident.severity.value:<8}] {incident.id} stages={','.join(stages)}")
        print()
        if incidents and timeline_entries:
            sample = max(incidents, key=lambda i: len(i.timeline))
            print("── sample incident timeline ───────────────")
            for entry in sample.timeline:
                print(f"  {entry.stage.value:<8} | {entry.title}")
            print()

    if failures:
        print(f"[!] {failures} scenario(s) failed")
        return 1
    print(f"[+] all {len(SCENARIOS)} scenarios passed ({total_alerts} alerts, "
          f"{len(incidents)} incidents)")
    return 0
