"""Command-line interface for AetherPulse."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from aetherpulse import __version__

from ..core.config import Config, default_config_path
from ..core.engine import AetherPulse
from ..core.models import Alert, Incident, Severity, Stage, TimelineEntry
from ..core.storage import Store
from ..detection.rules import rule_catalogue
from ..support.targets import TargetError, available_targets
from .report import (
    render_incident_json,
    render_markdown,
    render_summary_markdown,
    write_report,
)

BANNER = r"""
   _         _   _____             _
  / \   _ __| |_|  _   _ _   _  | | _____  __
 / _ \ | '_| __| | | | | ' \ | || |/ / _ \/ /
/_/ \_\| |  | |_| |_| | |_) ||   <|  __/ /
      \_/ \_| \__|\__|\___/|__\_|_|\_\___|_|
"""


def _print_banner() -> None:
    print(BANNER)
    print(f"  AetherPulse v{__version__} — behavioural monitor & incident timeline engine")
    print()


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def cmd_monitor(args: argparse.Namespace) -> int:
    config = Config.load(args.config)
    engine = AetherPulse(config, target_spec=args.target)
    duration = args.duration if args.duration and args.duration > 0 else None

    if args.report_dir:
        engine.on_incident(lambda incident: _emit_report(engine, incident, args.report_dir,
                                                         args.formats))
    try:
        if args.dashboard:
            url = engine.start_dashboard(args.dashboard_host, args.dashboard_port,
                                         args.dashboard_token)
            print(f"[+] dashboard live at {url}")
            if args.dashboard_token:
                print(f"[+] dashboard token: {args.dashboard_token}")
        engine.run(duration=duration, once=args.once)
    except TargetError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
    finally:
        engine.stop_dashboard()

    status = engine.status()
    if not args.quiet:
        print()
        print("── run summary ─────────────────────────────")
        order = ["uptime_seconds", "cycles", "signals", "alerts", "incidents",
                 "inspections", "yara_scans", "cpu_percent", "cpu_average",
                 "rss_mb", "signals_per_minute", "db_mb", "throttle", "tier"]
        for key in order:
            if key in status:
                print(f"  {key:<22} {status[key]}")
        if "targets" in status:
            print(f"  {'targets':<22} {', '.join(status['targets'])}")
        scan = status.get("process_scan")
        if isinstance(scan, dict):
            print(f"  {'process_scan':<22} tracked={scan.get('tracked', 0)} "
                  f"scans={scan.get('scans', 0)} light={scan.get('light_scans', 0)} "
                  f"deep={scan.get('deep_scans', 0)} "
                  f"trigger={scan.get('trigger')} polls={scan.get('trigger_polls', 0)} "
                  f"hits={scan.get('trigger_hits', 0)}")
    if args.summary:
        incidents = engine.current_incidents()
        text = render_summary_markdown(incidents)
        if args.summary == "-":
            print(text)
        else:
            path = write_report(Path(args.summary).expanduser(), text)
            print(f"[+] summary written to {path}")
    return 0


def _emit_report(engine: AetherPulse, incident: Incident, directory: str,
                 formats: Sequence[str]) -> None:
    out_dir = Path(directory).expanduser()
    stem = f"{time.strftime('%Y%m%d-%H%M%S')}-{incident.id}"
    for fmt in formats:
        content = (render_markdown(incident) if fmt == "markdown"
                   else render_incident_json(incident))
        suffix = "md" if fmt == "markdown" else "json"
        path = write_report(out_dir / f"{stem}.{suffix}", content)
        print(f"[+] report written: {path}")


def cmd_story(args: argparse.Namespace) -> int:
    """Print the generated attack story of an incident."""
    from ..response.story import StoryBuilder

    config = Config.load(args.config)
    data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
    db_path = data_dir / str(config.get("core.db_file", "aetherpulse.db"))
    if not db_path.exists():
        print(f"[!] database not found: {db_path}", file=sys.stderr)
        return 2
    store = Store(db_path)
    try:
        incidents = store.list_incidents(limit=200)
        if not incidents:
            print("[!] no incidents recorded", file=sys.stderr)
            return 2
        if args.incident:
            target = next((item for item in incidents
                           if item["id"].startswith(args.incident)), None)
            if target is None:
                print(f"[!] incident not found: {args.incident}", file=sys.stderr)
                return 2
        else:
            target = incidents[0]
        payload = store.get_incident(target["id"])
        if payload is None:
            print("[!] incident payload missing", file=sys.stderr)
            return 2
        incident = Incident.from_dict(payload) if hasattr(Incident, "from_dict") \
            else _incident_from_dict(payload)
        story = StoryBuilder().build(incident)
        if args.json:
            print(json.dumps(story.to_dict(), indent=2, ensure_ascii=False))
            return 0
        print(story.to_markdown())
        return 0
    finally:
        store.close()


def _incident_from_dict(payload: dict[str, Any]) -> Incident:
    """Rebuild an incident from its stored form."""
    alerts = []
    for item in payload.get("alerts", []):
        alerts.append(Alert(
            rule=item.get("rule", ""), title=item.get("title", ""),
            description=item.get("description", ""),
            severity=Severity(item.get("severity", "info")),
            ts=float(item.get("ts", 0.0)),
            stage=Stage(item.get("stage", "context")),
            score=float(item.get("score", 0.0)),
            entities=item.get("entities", {}),
            evidence=item.get("evidence", []),
            recommendation=item.get("recommendation", ""),
            mitre=item.get("mitre", []), id=item.get("id", ""),
        ))
    timeline = []
    for item in payload.get("timeline", []):
        timeline.append(TimelineEntry(
            ts=float(item.get("ts", 0.0)),
            stage=Stage(item.get("stage", "context")),
            title=item.get("title", ""),
            description=item.get("description", ""),
            actor=item.get("actor", ""),
            entities=item.get("entities", {}),
            evidence=item.get("evidence", []),
            alert_refs=item.get("alert_refs", []),
        ))
    return Incident(
        id=payload.get("id", ""), title=payload.get("title", ""),
        severity=Severity(payload.get("severity", "info")),
        score=float(payload.get("score", 0.0)),
        first_seen=float(payload.get("first_seen", 0.0)),
        last_seen=float(payload.get("last_seen", 0.0)),
        summary=payload.get("summary", ""),
        entities=payload.get("entities", {}),
        alerts=alerts, timeline=timeline,
        status=payload.get("status", "open"),
        story=payload.get("story", {}),
    )


def cmd_evidence(args: argparse.Namespace) -> int:
    """Build an evidence package for an incident."""
    from ..response.evidence import EvidenceBuilder

    config = Config.load(args.config)
    data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
    db_path = data_dir / str(config.get("core.db_file", "aetherpulse.db"))
    if not db_path.exists():
        print(f"[!] database not found: {db_path}", file=sys.stderr)
        return 2
    store = Store(db_path)
    try:
        incidents = store.list_incidents(limit=200)
        if not incidents:
            print("[!] no incidents recorded", file=sys.stderr)
            return 2
        if args.incident:
            target = next((item for item in incidents
                           if item["id"].startswith(args.incident)), None)
            if target is None:
                print(f"[!] incident not found: {args.incident}", file=sys.stderr)
                return 2
        else:
            target = incidents[0]
        payload = store.get_incident(target["id"])
        if payload is None:
            print("[!] incident payload missing", file=sys.stderr)
            return 2
        incident = _incident_from_dict(payload)
        if not incident.story:
            # An incident that was stored before the story generator
            # existed still gets one now.
            from ..response.story import StoryBuilder
            incident.story = StoryBuilder().build(incident).to_dict()
        # The signals of the incident, so that the package carries the
        # raw evidence and not only the conclusions.
        signals = [dict(signal) for signal in store.iter_signals(
            incident.first_seen - 60.0)]
        builder = EvidenceBuilder(args.output or (data_dir / "evidence"))
        package = builder.build(incident, signals=signals)
        print(f"[+] evidence package written: {package.directory}")
        for name in package.files:
            print(f"    {name}")
        print(f"[+] {len(package.manifest.get('files', []))} files hashed in "
              f"manifest.json")
        return 0
    finally:
        store.close()


def cmd_hunts(args: argparse.Namespace) -> int:
    """List, validate or run the hunts."""
    from ..analysis.hunts import HuntManager

    manager = HuntManager()
    paths = [Path(str(item)).expanduser()
             for item in (args.paths or [])]
    if not paths:
        paths = [Path(__file__).resolve().parent.parent / "rulesets" / "hunts"]
    errors: list[str] = []
    for directory in paths:
        if directory.is_dir():
            errors.extend(manager.load_directory(directory))
        elif directory.exists():
            hunts, file_errors = manager.load_file(directory)
            errors.extend(file_errors)
            for hunt in hunts:
                manager.add(hunt)
        else:
            errors.append(f"{directory}: not found")
    for error in errors:
        print(f"[!] {error}", file=sys.stderr)
    if not manager.hunts:
        print("[!] no hunts found", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(manager.to_dict(), indent=2, ensure_ascii=False))
        return 0
    print(f"{'HUNT':<44} {'SEVERITY':<10} {'EVERY':<8} {'MITRE'}")
    print("-" * 100)
    for hunt in manager.hunts.values():
        print(f"{hunt.name[:43]:<44} {hunt.severity.value:<10} "
              f"{int(hunt.every):<8} {', '.join(hunt.mitre)}")
        if hunt.description:
            print(f"{'':<44} {hunt.description.strip()[:120]}")
    return 0


def cmd_plugins(args: argparse.Namespace) -> int:
    """List the plugins that would be loaded."""
    from ..detection.rules import RuleContext
    from ..support.plugins import PluginManager

    config = Config.load(args.config)
    paths = [Path(str(item)).expanduser()
             for item in (config.get("plugins.paths", []) or [])]
    manager = PluginManager(context=RuleContext(host="", config=config))
    manager.paths = paths
    manager.load_all()
    if args.json:
        print(json.dumps(manager.to_dict(), indent=2, ensure_ascii=False))
        return 0
    for error in manager.errors:
        print(f"[!] {error}")
    if not manager.plugins:
        print("[!] no plugins found")
        print("[i] set plugins.paths in the configuration to a directory "
              "of Python files")
        return 0
    print(f"{'PLUGIN':<28} {'KIND':<12} {'VERSION':<10} DESCRIPTION")
    print("-" * 100)
    for entry in manager.plugins:
        print(f"{entry.name:<28} {entry.kind:<12} {entry.version:<10} "
              f"{entry.description}")
    return 0


def cmd_graph(args: argparse.Namespace) -> int:
    """Render the behavioural graph of the stored telemetry."""
    from ..analysis.query import QueryEngine

    config = Config.load(args.config)
    data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
    db_path = data_dir / str(config.get("core.db_file", "aetherpulse.db"))
    if not db_path.exists():
        print(f"[!] database not found: {db_path}", file=sys.stderr)
        return 2
    engine = QueryEngine(db_path, live=False)
    try:
        with engine:
            rows = engine.run(
                "SELECT process, ppid, user, COUNT(*) AS n FROM signals "
                "WHERE category = 'process' AND ts >= ? "
                "AND ppid IS NOT NULL AND ppid != 2 "
                "GROUP BY process, ppid, user ORDER BY n DESC LIMIT ?",
                (time.time() - args.window, args.limit)).rows
            if not rows:
                print("[!] no process activity in the window")
                return 0
            lines = ["digraph aetherpulse {", "  rankdir=LR;"]
            for process, _ppid, user, count in rows:
                node = str(process or "?")
                label = node.replace('"', "'")
                lines.append(f'  "{label}" [label="{label}", '
                             f'color="#4f8ef7", tooltip="{user} x{count}"];')
            lines.append("}")
            dot = "\n".join(lines)
            if args.format == "dot":
                print(dot)
            else:
                print(f"{'PROCESS':<28} {'PPID':<8} {'USER':<12} COUNT")
                print("-" * 70)
                for process, ppid, user, count in rows:
                    print(f"{str(process or '?')[:27]:<28} {ppid or '-'!s:<8} "
                          f"{str(user or '-')[:11]:<12} {count}")
                print(f"\n[i] {len(rows)} processes; use --format dot for "
                      f"the Graphviz rendering")
            return 0
    finally:
        engine.close()


def cmd_rules(args: argparse.Namespace) -> int:
    catalogue = rule_catalogue()
    if args.json:
        print(json.dumps(catalogue, indent=2, ensure_ascii=False))
        return 0
    print(f"{'RULE':<24} {'SEVERITY':<10} {'STAGE':<8} DESCRIPTION")
    print("-" * 100)
    for rule in catalogue:
        print(f"{rule['name']:<24} {rule['severity']:<10} {rule['stage']:<8} {rule['description']}")
    return 0


def cmd_query(args: argparse.Namespace) -> int:
    """The SQL console - the analyst's Swiss army knife."""
    from ..analysis.nlquery import suggest, translate
    from ..analysis.query import QueryEngine, QueryError, format_results

    config = Config.load(args.config)
    data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
    db_path = Path(args.db) if args.db else (
        data_dir / str(config.get("core.db_file", "aetherpulse.db")))
    if not db_path.exists():
        print(f"[!] database not found: {db_path}", file=sys.stderr)
        print("[!] run 'aetherpulse monitor' first", file=sys.stderr)
        return 2

    try:
        engine = QueryEngine(db_path, max_rows=int(args.limit),
                             live=not args.no_live)
    except Exception as exc:  # pragma: no cover - defensive
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    try:
        with engine:
            if args.tables:
                catalogue = engine.tables()
                if args.json:
                    print(json.dumps(catalogue, indent=2, ensure_ascii=False))
                    return 0
                print(f"{'TABLE':<16} {'COLUMNS':<10} DESCRIPTION")
                print("-" * 100)
                for table in catalogue:
                    columns = ", ".join(table["columns"][:6])
                    if len(table["columns"]) > 6:
                        columns += ", ..."
                    print(f"{table['name']:<16} {len(table['columns']):<10} {table['doc']}")
                    print(f"{'':<16} {'':<10}   columns: {columns}")
                print("\n[!] run 'aetherpulse query \"SELECT ... FROM signals\"' to query")
                return 0
            if args.describe:
                print(engine.describe(args.describe))
                return 0

            sql = args.sql or ""
            params: list[Any] = []
            if args.nl:
                translation = translate(args.nl, limit=int(args.limit))
                if translation.error:
                    print(f"[!] {translation.error}", file=sys.stderr)
                    return 2
                sql = translation.sql
                params = translation.params
                print(f"[i] {translation.explanation}")
                print(f"[i] confidence: {translation.confidence:.0%}")
                for hint in suggest(args.nl):
                    print(f"[i] hint: {hint}")
                print(f"[i] SQL: {sql}\n")
            elif not sql:
                print("[!] provide a SQL statement or use --nl", file=sys.stderr)
                return 2

            engine.refresh_live()
            result = engine.run(sql, params)
            if result.error:
                print(f"[!] query error: {result.error}", file=sys.stderr)
                return 1
            print(format_results(result, fmt=args.format))
            print(f"\n[i] {len(result.rows)} row(s) in {result.elapsed_ms:.1f} ms")
            return 0
    except QueryError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    finally:
        engine.close()


def cmd_targets(args: argparse.Namespace) -> int:
    try:
        targets = list(available_targets())
    except Exception as exc:  # pragma: no cover - defensive
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([
            {"kind": t.kind, "name": t.name, "pid": t.pid, "runtime": t.runtime,
             "container_id": t.container_id, "labels": t.labels}
            for t in targets
        ], indent=2, ensure_ascii=False))
        return 0
    print(f"{'KIND':<12} {'NAME':<28} {'PID':<8} {'RUNTIME':<16} CONTAINER")
    print("-" * 90)
    for target in targets:
        pid = str(target.pid) if target.pid else "-"
        cid = (target.container_id or "")[:12] or "-"
        print(f"{target.kind:<12} {target.name:<28} {pid:<8} "
              f"{(target.runtime or '-'):<16} {cid}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    config = Config.load(args.config)
    data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
    db_path = data_dir / str(config.get("core.db_file", "aetherpulse.db"))
    if not db_path.exists():
        print(f"[!] no database at {db_path} - run 'aetherpulse monitor' first", file=sys.stderr)
        return 2
    store = Store(db_path)
    try:
        if args.incident:
            payload = store.get_incident(args.incident)
            if payload is None:
                print(f"[!] incident not found: {args.incident}", file=sys.stderr)
                return 1
            incident = _incident_from_dict(payload)
        else:
            incidents = store.list_incidents(args.limit)
            if not incidents:
                print("No incidents recorded.")
                return 0
            if args.json:
                print(json.dumps(incidents, indent=2, ensure_ascii=False))
                return 0
            print(render_summary_markdown([]) if False else "")
            for row in incidents:
                print(f"[{row['severity'].upper():<8}] {row['id']} {row['title']} "
                      f"(score {row['score']:.1f}, {row['status']})")
            return 0

        if args.json:
            print(render_incident_json(incident))
        else:
            print(render_markdown(incident))
        if args.output:
            path = write_report(Path(args.output).expanduser(),
                                 render_markdown(incident) if not args.json
                                 else render_incident_json(incident))
            print(f"\n[+] report written to {path}", file=sys.stderr)
        return 0
    finally:
        store.close()


def cmd_pcap(args: argparse.Namespace) -> int:
    """Analyse a pcap capture file offline (no privileges required)."""
    from ..collectors.pcap import analyse_file

    path = Path(args.file).expanduser()
    if not path.exists():
        print(f"[!] file not found: {path}", file=sys.stderr)
        return 2
    summary = analyse_file(path)
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    print("── pcap summary ────────────────────────────────────────")
    print(f"  file              {summary['file']}")
    if summary["error"]:
        print(f"  error             {summary['error']}")
    print(f"  packets           {summary['packets']}")
    print(f"  bytes             {summary['bytes']}")
    print(f"  duration          {summary['duration']}s")
    print(f"  link type         {summary['link_type']}")
    print(f"  unique flows      {summary['unique_flows']}")
    print(f"  payload bytes     {summary['total_payload_bytes']}")
    print()
    if summary["protocols"]:
        print("── protocols ──────────────────────────────────────────")
        for proto, count in sorted(summary["protocols"].items(), key=lambda kv: -kv[1]):
            print(f"  {proto:<10} {count}")
        print()
    if summary["top_flows"]:
        print("── top flows by payload ───────────────────────────────")
        print(f"  {'SRC':<22} {'DST':<22} {'PROTO':<6} {'PKTS':>6} {'PAYLOAD':>10}")
        for flow in summary["top_flows"][:15]:
            src = f"{flow['src_ip']}:{flow['src_port']}"
            dst = f"{flow['dst_ip']}:{flow['dst_port']}"
            print(f"  {src:<22} {dst:<22} {flow['proto']:<6} "
                  f"{flow['packets']:>6} {flow['payload_bytes']:>10}")
        print()
    dns = summary["dns"]
    if dns["counts"]:
        print("── dns ────────────────────────────────────────────────")
        print(f"  queries {dns['counts'].get('queries', 0)}  "
              f"responses {dns['counts'].get('responses', 0)}")
        if dns["top_domains"]:
            print("  top domains:")
            for domain, count in dns["top_domains"][:15]:
                print(f"    {count:>6}  {domain}")
        print()

    if args.detect:
        _pcap_detect(path)
    return 0


def _pcap_detect(path: Path) -> None:
    """Run the payload rule set against a pcap file."""
    from ..collectors.bridge import packet_to_signal
    from ..collectors.pcap import PcapReader
    from ..core.config import Config
    from ..detection.payload_rules import build_payload_rules
    from ..detection.rules import RuleContext

    config = Config.load()
    context = RuleContext(host="pcap", config=config)
    rules = build_payload_rules(context)
    reader = PcapReader(path)
    alerts = []
    count = 0
    for packet in reader.packets():
        count += 1
        if count > 500_000:
            break
        signal = packet_to_signal(packet, "pcap")
        for rule in rules:
            try:
                alert = rule.evaluate(signal)
            except Exception:
                continue
            if alert is not None:
                alerts.append(alert)
    print("── detections ─────────────────────────────────────────")
    if not alerts:
        print("  no payload-tier detections fired")
        return
    for alert in alerts:
        print(f"  [{alert.severity.value.upper():<8}] {alert.rule}: {alert.title}")
        print(f"            {alert.description}")


def cmd_capabilities(args: argparse.Namespace) -> int:
    """Show the detailed capability profile."""
    from ..core.capabilities import probe
    caps = probe()
    if args.json:
        print(json.dumps(caps.to_dict(), indent=2, ensure_ascii=False))
        return 0
    print("── capability profile ─────────────────────────────────")
    print(f"  tier              {caps.tier()}")
    print(f"  euid              {caps.euid}")
    print(f"  capabilities      {', '.join(sorted(caps.to_dict()['capabilities'])) or '(none)'}")
    print()
    for label, value in (
        ("raw packet capture", caps.packet_capture),
        ("audit netlink", caps.audit_netlink),
        ("proc connector", caps.proc_connector),
        ("ptrace", caps.ptrace),
        ("inotify", caps.inotify),
        ("BPF socket filter", caps.bpf),
        ("cgroup v2", caps.cgroup_v2),
        ("user namespaces", caps.user_namespaces),
    ):
        mark = "available" if value else "unavailable"
        print(f"  {label:<22} {mark}")
    if caps.raw_socket_error:
        print(f"\n  packet capture note: {caps.raw_socket_error}")
        print("  Enable with:  sudo setcap cap_net_raw+ep $(readlink -f $(which python3))")
    print()
    print("AetherPulse always works without privileges; higher tiers add fidelity.")
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    """Show or reset the learned behavioural profile."""
    from ..detection.baseline import Baseline

    config = Config.load(args.config)
    data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
    profile = Baseline(data_dir / "baseline.json")
    profile.load()
    if args.reset:
        try:
            (data_dir / "baseline.json").unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"[!] could not reset baseline: {exc}", file=sys.stderr)
            return 1
        print("[+] baseline profile reset")
        return 0
    summary = profile.summary()
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    print("── behavioural baseline ─────────────────────────────────")
    if not summary["hosts"]:
        print("  no profile yet - run 'aetherpulse monitor' to learn one")
        return 0
    for host, stats in summary["hosts"].items():
        print(f"  host {host}")
        print(f"    destinations   {stats['destinations']}")
        print(f"    ports          {stats['ports']}")
        print(f"    users          {stats['users']}")
        print(f"    processes      {stats['processes']}")
    print(f"\n  profile: {summary['path']}")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    """Look inside a process: its memory, its files, its environment.

    This is the escalated tier, used by hand. It is the same
    inspection the engine runs by itself when a rule flags a process.
    """
    from ..analysis.inspect import DeepInspector, render_report

    inspector = DeepInspector()
    if args.pid:
        pids = [args.pid]
    else:
        pids = [os.getpid()]
    reports = []
    for pid in pids:
        report = inspector.inspect(pid, host=args.host)
        reports.append(report.to_dict())
        if not args.json:
            print(render_report(report))
            print()
    if args.json:
        print(json.dumps(reports if len(reports) > 1 else reports[0],
                         indent=2, ensure_ascii=False))
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan a file with the YARA rules.

    This is the offline half of the YARA tier: the engine scans the
    binary of a process it has already flagged, and this command scans
    whatever the analyst points at - a sample, a dropper, a log file, a
    whole directory.
    """
    from ..detection.yara_scan import FileScanner, YaraRuleSet, matches_to_dicts

    ruleset = YaraRuleSet.load(args.rules or ())
    for error in ruleset.errors:
        print(f"[!] {error}", file=sys.stderr)
    if not ruleset.rules:
        print("[!] no YARA rules are loaded", file=sys.stderr)
        return 2
    scanner = FileScanner(ruleset, max_bytes=args.max_bytes)

    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"[!] {target} does not exist", file=sys.stderr)
        return 2

    if target.is_dir():
        files = sorted(path for path in target.rglob("*")
                       if path.is_file() and not path.is_symlink())
        files = files[:args.max_files]
    else:
        files = [target]

    report: list[dict[str, Any]] = []
    for path in files:
        try:
            matches = scanner.scan(path)
        except OSError as exc:
            if not args.json:
                print(f"[!] {path}: {exc}", file=sys.stderr)
            continue
        if not matches:
            continue
        entry = {
            "path": str(path),
            "matches": matches_to_dicts(matches),
        }
        report.append(entry)
        if args.json:
            continue
        print(f"\n{path}")
        print("-" * min(len(str(path)), 78))
        for match in matches:
            severity = str(match.meta.get("severity", "medium"))
            tags = (" ".join(match.tags)) if match.tags else ""
            print(f"  [{severity:<8}] {match.rule}" + (f"  ({tags})" if tags else ""))
            description = match.meta.get("description", "")
            if description:
                print(f"             {description}")
            mitre = match.meta.get("mitre", "")
            if mitre:
                print(f"             MITRE: {mitre}")
            for identifier, places in sorted(match.strings.items()):
                shown = ", ".join(f"{offset}+{length}" for offset, length in places[:6])
                more = "" if len(places) <= 6 else f" (+{len(places) - 6} more)"
                print(f"             {identifier} at {shown}{more}")

    if args.json:
        print(json.dumps({
            "files_scanned": len(files),
            "files_with_matches": len(report),
            "results": report,
        }, indent=2, ensure_ascii=False))
    else:
        print()
        print(f"{len(files)} file(s) scanned, {len(report)} with matches, "
              f"{len(ruleset)} rule(s) loaded.")
    return 0


def cmd_response(args: argparse.Namespace) -> int:
    """Show the response playbooks and what they have done.

    Two things are shown: the playbooks the configuration declares -
    and the errors of the ones that could not be understood - and the
    records of the actions that actually ran.
    """
    from ..response.response import parse_playbooks

    config = Config.load(args.config)
    document = config.get("response", {}) or {}
    if not isinstance(document, dict):
        document = {}
    playbooks, errors = parse_playbooks(document)

    records: list[dict[str, Any]] = []
    data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
    db_path = data_dir / str(config.get("core.db_file", "aetherpulse.db"))
    if db_path.exists():
        store = Store(db_path)
        try:
            records = store.recent_responses(limit=args.limit)
        finally:
            store.close()

    if args.json:
        print(json.dumps({
            "enabled": bool(config.get("response.enabled", False)),
            "dry_run": bool(config.get("response.dry_run", False)),
            "playbooks": [
                {
                    "name": playbook.name,
                    "description": playbook.description,
                    "rules": list(playbook.rules),
                    "severities": list(playbook.severities),
                    "actions": [{"action": action.action, **action.options}
                                for action in playbook.actions],
                    "cooldown": playbook.cooldown,
                    "max_per_hour": playbook.max_per_hour,
                    "expect": playbook.expect,
                }
                for playbook in playbooks
            ],
            "errors": errors,
            "responses": records,
        }, indent=2, ensure_ascii=False))
        return 0

    state = "on" if config.get("response.enabled", False) else "off"
    if state == "on" and config.get("response.dry_run", False):
        state = "on (dry run - nothing is actually done)"
    print(f"response tier: {state}")
    if errors:
        print()
        print("playbooks that could not be used:")
        for error in errors:
            print(f"  [!] {error}")
    if playbooks:
        print()
        print(f"{'PLAYBOOK':<28} {'RULES':<28} {'ACTIONS':<30} {'COOLDOWN':<9} {'/HOUR'}")
        print("-" * 110)
        for playbook in playbooks:
            actions = ", ".join(action.action for action in playbook.actions)
            rules = ", ".join(playbook.rules) or "*"
            print(f"{playbook.name[:27]:<28} {rules[:27]:<28} {actions[:29]:<30} "
                  f"{playbook.cooldown:<9.0f} {playbook.max_per_hour}")
            if playbook.description:
                print(f"{'':<28} {playbook.description[:100]}")
    else:
        print()
        print("no playbooks are declared - the engine only observes")

    if records:
        print()
        print(f"{'WHEN':<20} {'PLAYBOOK':<24} {'ACTION':<18} {'STATUS':<10} DETAIL")
        print("-" * 110)
        for record in records:
            when = time.strftime("%Y-%m-%d %H:%M:%S",
                                 time.localtime(record.get("ts", 0.0)))
            print(f"{when:<20} {str(record.get('playbook', ''))[:23]:<24} "
                  f"{str(record.get('action', ''))[:17]:<18} "
                  f"{str(record.get('status', ''))[:9]:<10} "
                  f"{str(record.get('detail', ''))[:60]}")
    else:
        print()
        print("no response has been executed yet")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Environment check: what can this host observe?"""
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, fn) -> None:
        try:
            ok, detail = fn()
        except Exception as exc:  # pragma: no cover - defensive
            ok, detail = False, str(exc)
        checks.append((name, ok, detail))

    check("/proc readable", lambda: (True, str(Path("/proc").resolve())))
    check("network namespace isolation",
          lambda: (Path("/proc/self/ns/net").exists(), os_readlink("/proc/self/ns/net")))
    check("journalctl available", lambda: (_which("journalctl"), _which("journalctl") or "missing"))
    check("docker CLI", lambda: (_which("docker"), _which("docker") or "missing"))
    check("podman CLI", lambda: (_which("podman"), _which("podman") or "missing"))
    check("unshare available", lambda: (_which("unshare"), _which("unshare") or "missing"))
    check("root privileges", lambda: (True, f"euid={__import__('os').geteuid()}"))
    check("/proc/net/tcp readable", lambda: (Path("/proc/net/tcp").exists(), "tcp tables"))
    check("foreign namespaces",
          lambda: (_ns_count(), f"{_ns_count()} found"))

    print(f"{'CHECK':<28} {'STATUS':<8} DETAIL")
    print("-" * 80)
    for name, ok, detail in checks:
        print(f"{name:<28} {'OK' if ok else 'NO':<8} {detail}")
    print()
    print("AetherPulse needs no external dependencies. Docker/Podman are optional:")
    print("targets can be observed through their Linux namespaces directly.")
    return 0


def _which(name: str) -> str | None:
    import shutil
    return shutil.which(name)


def os_readlink(path: str) -> str:
    import os
    try:
        return os.readlink(path)
    except OSError:
        return "unavailable"


def _ns_count() -> int:
    from ..support.targets import discover_namespace_targets
    return len(discover_namespace_targets())


def cmd_selftest(args: argparse.Namespace) -> int:
    """Run a self-contained detection simulation (no privileges needed)."""
    from ..support.selftest import run_selftest
    return run_selftest(verbose=not args.quiet)


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aetherpulse",
        description="AetherPulse — behavioural monitor, network analyser and incident timeline engine.",
    )
    parser.add_argument("--version", action="version", version=f"AetherPulse {__version__}")
    parser.add_argument("-c", "--config", default=None,
                        help=f"config file (default: {default_config_path()})")
    sub = parser.add_subparsers(dest="command")

    monitor = sub.add_parser("monitor", help="run continuous monitoring")
    monitor.add_argument("-t", "--target", default=None,
                         help="local | pid:<n> | docker:<name> | podman:<name> | auto | ns:<path>")
    monitor.add_argument("-d", "--duration", type=float, default=0.0,
                         help="stop after N seconds (0 = run until interrupted)")
    monitor.add_argument("--once", action="store_true", help="run a single collection cycle")
    monitor.add_argument("--report-dir", default=None, help="write incident reports here")
    monitor.add_argument("--summary", default=None,
                         help="write a summary report to this path ('-' for stdout)")
    monitor.add_argument("--formats", nargs="+", default=["markdown"],
                         choices=["markdown", "json"], help="report formats")
    monitor.add_argument("--dashboard", action="store_true",
                         help="serve the live web dashboard")
    monitor.add_argument("--dashboard-host", default="127.0.0.1")
    monitor.add_argument("--dashboard-port", type=int, default=8787)
    monitor.add_argument("--dashboard-token", default="",
                         help="require this token on dashboard requests")
    monitor.add_argument("-q", "--quiet", action="store_true", help="suppress the run summary")
    monitor.set_defaults(func=cmd_monitor)

    rules = sub.add_parser("rules", help="list detection rules")
    rules.add_argument("--json", action="store_true")
    rules.set_defaults(func=cmd_rules)

    query = sub.add_parser("query", help="query the telemetry with SQL (osquery style)")
    query.add_argument("sql", nargs="?", default="", help="the SQL statement to run")
    query.add_argument("--nl", default="", metavar="QUESTION",
                       help="ask a question in Arabic or English instead of SQL")
    query.add_argument("--tables", action="store_true",
                       help="list the available tables and their columns")
    query.add_argument("--describe", default="", metavar="TABLE",
                       help="describe one table")
    query.add_argument("--db", default="", help="path to the database file")
    query.add_argument("--limit", type=int, default=200, help="maximum rows to return")
    query.add_argument("--format", default="table",
                       choices=["table", "json", "csv", "markdown"],
                       help="output format")
    query.add_argument("--no-live", action="store_true",
                       help="do not refresh the live process and socket tables")
    query.add_argument("--json", action="store_true",
                       help="emit JSON (with --tables)")
    query.set_defaults(func=cmd_query)

    story = sub.add_parser("story", help="generate the attack story of an incident")
    story.add_argument("-i", "--incident", default="",
                       help="incident id (prefix is enough)")
    story.add_argument("--json", action="store_true")
    story.set_defaults(func=cmd_story)

    evidence = sub.add_parser("evidence", help="build an evidence package")
    evidence.add_argument("-i", "--incident", default="",
                          help="incident id (prefix is enough)")
    evidence.add_argument("-o", "--output", default="",
                          help="directory to write the package into")
    evidence.set_defaults(func=cmd_evidence)

    hunts = sub.add_parser("hunts", help="list the scheduled hunts")
    hunts.add_argument("paths", nargs="*", help="hunt files or directories")
    hunts.add_argument("--json", action="store_true")
    hunts.set_defaults(func=cmd_hunts)

    plugins = sub.add_parser("plugins", help="list the loaded plugins")
    plugins.add_argument("--json", action="store_true")
    plugins.set_defaults(func=cmd_plugins)

    graph = sub.add_parser("graph", help="render the behavioural graph")
    graph.add_argument("--window", type=float, default=3600.0,
                       help="how far back to look, in seconds")
    graph.add_argument("--limit", type=int, default=100)
    graph.add_argument("--format", default="table", choices=["table", "dot"])
    graph.set_defaults(func=cmd_graph)

    targets = sub.add_parser("targets", help="list observable targets")
    targets.add_argument("--json", action="store_true")
    targets.set_defaults(func=cmd_targets)

    report = sub.add_parser("report", help="render stored incidents")
    report.add_argument("-i", "--incident", default=None, help="incident id to render")
    report.add_argument("--json", action="store_true", help="emit JSON")
    report.add_argument("-o", "--output", default=None, help="also write the report to this path")
    report.add_argument("--limit", type=int, default=20)
    report.set_defaults(func=cmd_report)

    doctor = sub.add_parser("doctor", help="check host observation capabilities")
    doctor.set_defaults(func=cmd_doctor)

    caps = sub.add_parser("capabilities", help="detailed capability profile")
    caps.add_argument("--json", action="store_true")
    caps.set_defaults(func=cmd_capabilities)

    inspect = sub.add_parser(
        "inspect", help="look inside a process (memory, files, environment)")
    inspect.add_argument("pid", type=int, nargs="?", default=0,
                         help="the pid to inspect (default: this process)")
    inspect.add_argument("--json", action="store_true")
    inspect.add_argument("--host", default="localhost")
    inspect.set_defaults(func=cmd_inspect)

    baseline = sub.add_parser("baseline", help="inspect the learned behavioural profile")
    baseline.add_argument("--json", action="store_true")
    baseline.add_argument("--reset", action="store_true", help="discard the profile")
    baseline.set_defaults(func=cmd_baseline)

    pcap = sub.add_parser("pcap", help="analyse a pcap capture file offline")
    pcap.add_argument("file", help="path to a .pcap file")
    pcap.add_argument("--json", action="store_true")
    pcap.add_argument("--detect", action="store_true",
                      help="also run the payload detection rules")
    pcap.set_defaults(func=cmd_pcap)

    scan = sub.add_parser("scan", help="scan a file or a directory with the YARA rules")
    scan.add_argument("path", help="the file or the directory to scan")
    scan.add_argument("-r", "--rules", action="append", default=[],
                      help="a directory of extra YARA rules (may be repeated)")
    scan.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024,
                      help="the largest prefix of a file to read (default: 8 MiB)")
    scan.add_argument("--max-files", type=int, default=2000,
                      help="the largest number of files to scan in a directory")
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=cmd_scan)

    response = sub.add_parser(
        "response", help="show the response playbooks and what they have done")
    response.add_argument("--json", action="store_true")
    response.add_argument("--limit", type=int, default=50,
                          help="how many response records to show")
    response.set_defaults(func=cmd_response)

    selftest = sub.add_parser("selftest", help="run a synthetic detection test")
    selftest.add_argument("-q", "--quiet", action="store_true")
    selftest.set_defaults(func=cmd_selftest)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        _print_banner()
        parser.print_help()
        return 0
    if args.command != "selftest" and not getattr(args, "json", False):
        _print_banner()
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        return 130
    except TargetError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
