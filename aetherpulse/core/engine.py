"""The monitoring engine.

Responsibilities:

* own the collectors, rules, correlator and store;
* drive them on a schedule that adapts to the configured CPU budget;
* emit alerts, incidents and rendered reports.

The engine is designed to be *quiet*: it prints a line per event, keeps
bounded in-memory state, and never blocks the monitored workload.
"""

from __future__ import annotations

import os
import shlex
import signal
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..analysis.causal_graph import CausalGraph
from ..analysis.correlate import Correlator
from ..analysis.hunts import HuntManager
from ..analysis.inspect import DeepInspector
from ..analysis.intel import Enricher
from ..analysis.intel import build_from_config as build_enricher
from ..collectors.bridge import PacketSignalBridge
from ..collectors.collectors import (
    FileLogCollector,
    JournalCollector,
    NetCollector,
    ProcessIndex,
)
from ..collectors.ebpf import EbpfCollector, build_ebpf_collector
from ..collectors.execwatch import ExecWatcher
from ..collectors.kernel_events import KernelEventCollector
from ..collectors.lineage import LineageWatcher
from ..collectors.procscan import ProcScanner
from ..detection.baseline import Baseline
from ..detection.behaviour import (
    BehaviourEngine,
    BehaviourGraph,
    SequenceAnomalyRule,
    SequenceMiner,
)
from ..detection.falco_rules import FalcoRule, compile_ruleset, load_ruleset
from ..detection.payload_rules import build_payload_rules
from ..detection.rules import Rule, RuleContext, build_rules
from ..detection.sigma import build_sigma_rules
from ..detection.yara_scan import (
    DEFAULT_MAX_BYTES as DEFAULT_YARA_MAX_BYTES,
)
from ..detection.yara_scan import (
    FileScanner,
    YaraRuleSet,
    executable_of,
    severity_of,
)
from ..response.response import ResponseManager
from ..support.plugins import PluginManager
from ..support.targets import Target, resolve_target
from ..ui.notify import build_from_config as build_dispatcher
from .capabilities import Capabilities, probe
from .config import Config
from .models import Alert, Incident, Severity, Signal, Stage, now
from .schema import boot_id, signal_to_event
from .storage import Store


@dataclass(slots=True)
class EngineStats:
    started_at: float = field(default_factory=now)
    cycles: int = 0
    signals: int = 0
    alerts: int = 0
    incidents: int = 0
    inspections: int = 0
    yara_scans: int = 0
    cpu_percent: float = 0.0
    cpu_average: float = 0.0
    rss_mb: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        elapsed = max(now() - self.started_at, 0.001)
        return {
            "uptime_seconds": round(elapsed, 1),
            "cycles": self.cycles,
            "signals": self.signals,
            "alerts": self.alerts,
            "incidents": self.incidents,
            "inspections": self.inspections,
            "yara_scans": self.yara_scans,
            "cpu_percent": round(self.cpu_percent, 2),
            "cpu_average": round(self.cpu_average, 2),
            "rss_mb": round(self.rss_mb, 1),
            "signals_per_minute": round(self.signals / elapsed * 60, 1),
        }


#: The severity ladder, used to compare a severity with the configured
#: threshold of the escalated inspection.
_SEVERITY_LADDER = {
    "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

#: The threshold the escalated inspection uses when the configured one
#: cannot be understood.
DEFAULT_INSPECT_SEVERITY = "high"


def _severity_at_least(severity: Any, threshold: str) -> bool:
    """Whether a severity reaches a threshold given by name."""
    try:
        current = _SEVERITY_LADDER.get(str(getattr(severity, "value", severity)),
                                       0)
    except Exception:  # pragma: no cover - defensive
        return False
    needed = _SEVERITY_LADDER.get(str(threshold).lower(),
                                  _SEVERITY_LADDER[DEFAULT_INSPECT_SEVERITY])
    return current >= needed


#: The kernel's CPU accounting resolution (normally 100 Hz).
_CLOCK_TICKS = os.sysconf("SC_CLK_TCK") or 100

#: The interpreters whose first argument is a script. Only the scripts
#: of these are looked at, so the cost of the YARA tier stays at zero
#: for the ordinary programs.
SCRIPT_INTERPRETERS = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh",
    "python", "python2", "python3", "perl", "ruby", "php", "node",
    "lua", "awk", "gawk",
})


class ResourceGovernor:
    """Tracks the engine's own CPU cost and adapts polling to stay cheap."""

    # The kernel accounts CPU time in ticks (normally 100 Hz), so a very
    # short window cannot resolve anything below one tick. Sampling over
    # a full second gives a stable, meaningful number.
    MIN_WINDOW = 1.0

    def __init__(self, target_percent: float = 2.0) -> None:
        self.target_percent = max(target_percent, 0.1)
        self._last_total = 0
        self._last_time = time.monotonic()
        self._primed = False
        self._start_total = 0
        self._start_time = self._last_time
        self.current_percent = 0.0
        self.average_percent = 0.0
        self.throttle = 1.0  # multiplier applied to intervals

    def _read_total(self) -> int:
        """The process' accumulated CPU time, in ticks."""
        try:
            with open("/proc/self/stat") as handle:
                raw = handle.read()
        except OSError:
            return -1
        close = raw.rfind(")")
        fields = raw[close + 2:].split()
        if len(fields) < 13:
            return -1
        try:
            return int(fields[11]) + int(fields[12])
        except ValueError:
            return -1

    def sample(self, fixed_cost: float = 0.0) -> float:
        """Measure the engine's own CPU cost.

        The value is expressed as a percentage of a *single* CPU core,
        because that is the number that matters for a monitoring agent: a
        value of 2.0 means "two percent of one core". Normalising by the
        core count would hide real cost on a many-core machine.

        ``fixed_cost`` is the CPU already spent by a component that
        cannot be slowed down (the fast process watcher). It is excluded
        from the *throttling decision* only: the reported number always
        shows the real, total cost.
        """
        total = self._read_total()
        if total < 0:
            return self.current_percent
        current = time.monotonic()
        if not self._primed:
            # The first sample only establishes the baseline - process
            # startup cost must not be reported as steady-state usage.
            self._last_total = total
            self._last_time = current
            self._start_total = total
            self._start_time = current
            self._primed = True
            return 0.0

        # The lifetime average is always up to date and never noisy.
        lifetime = current - self._start_time
        if lifetime > 0:
            self.average_percent = max(
                0.0, (total - self._start_total) / (_CLOCK_TICKS)
                / lifetime * 100.0)

        elapsed = current - self._last_time
        if elapsed < self.MIN_WINDOW:
            # Too short to be meaningful: keep the previous reading.
            return self.current_percent
        ticks = _CLOCK_TICKS
        consumed = (total - self._last_total) / ticks
        self._last_total = total
        self._last_time = current
        self.current_percent = max(0.0, consumed / elapsed * 100.0)

        # Scale intervals up when over budget, back down when comfortably
        # under. The decay is deliberately gentle so that a single busy
        # moment does not permanently slow the engine down.
        adjustable = max(0.0, self.current_percent - fixed_cost / elapsed * 100.0)
        if adjustable > self.target_percent * 1.5:
            self.throttle = min(self.throttle * 1.25, 4.0)
        elif adjustable < self.target_percent * 0.7:
            self.throttle = max(self.throttle / 1.1, 1.0)
        return self.current_percent

    def interval(self, base: float) -> float:
        return base * self.throttle


class AetherPulse:
    """Top-level monitoring engine."""

    def __init__(self, config: Config | None = None, *,
                 target_spec: str | None = None,
                 store: Store | None = None,
                 output: Callable[[str], None] | None = None) -> None:
        self.config = config or Config.load()
        self.target_spec = target_spec or self.config.get("target.spec", "local")
        self.output = output or (lambda line: print(line, flush=True))
        self.stats = EngineStats()

        data_dir = self.config.path_value("core.data_dir", "~/.local/share/aetherpulse")
        data_dir.mkdir(parents=True, exist_ok=True)
        db_path = data_dir / str(self.config.get("core.db_file", "aetherpulse.db"))
        self.store = store or Store(
            db_path,
            retention_hours=float(self.config.get("core.retention_hours", 72)),
            max_db_mb=float(self.config.get("core.max_db_mb", 128)),
        )

        self.targets: list[Target] = []
        self.process_index = ProcessIndex()
        self.net_collectors: list[NetCollector] = []
        self.log_collectors: list[FileLogCollector] = []
        self.journal: JournalCollector | None = None
        self.exec_watcher: ExecWatcher | None = None
        self.kernel_events: KernelEventCollector | None = None
        self.ebpf: EbpfCollector | None = None
        self.hunts = HuntManager()
        self.hunt_query: Any = None
        self.intel: Enricher | None = None
        self._next_plugin: float = 0.0
        self.proc_scanner = ProcScanner(
            deep_interval=float(self.config.get("collect.process_deep_interval", 1.0)),
            trigger_interval=float(self.config.get("collect.pid_trigger_interval", 0.02)),
            burst_interval=float(self.config.get("collect.pid_trigger_burst_interval", 0.005)),
            trigger_enabled=bool(self.config.get("collect.pid_trigger", True)),
        )
        self.capture: Any = None
        self.bridge: PacketSignalBridge | None = None
        self.lineage: LineageWatcher | None = None
        self.capabilities: Capabilities = probe()

        self.context = RuleContext(host="", config=self.config)
        self.plugins = PluginManager(context=self.context)
        self.rules: list[Rule] = build_rules(self.context)
        self.payload_rules: list[Rule] = []
        self.sigma_rules: list[Rule] = []
        self.sigma_errors: list[str] = []
        self.falco_rules: list[Rule] = []
        self.falco_errors: list[str] = []
        self.behaviour = BehaviourEngine(
            enabled=bool(self.config.get("behaviour.enabled", True)),
            graph=BehaviourGraph(
                max_nodes=int(self.config.get("behaviour.max_nodes", 4000)),
                max_edges=int(self.config.get("behaviour.max_edges", 12000)),
                ttl=float(self.config.get("behaviour.ttl", 3600.0)),
            ),
            miner=SequenceMiner(
                max_order=int(self.config.get("behaviour.max_order", 4)),
                decay_seconds=float(self.config.get("behaviour.decay", 86400.0)),
            ),
        )
        self.sequence_rule = SequenceAnomalyRule(
            self.context, self.behaviour,
            min_surprisal=float(self.config.get("behaviour.min_surprisal", 4.0)),
            min_samples=int(self.config.get("behaviour.min_samples", 40)),
        )
        # The sequence model is persisted, so that a learning period
        # actually pays off: the second run of the day starts with the
        # chains the host produced the day before.
        self.behaviour_path = data_dir / "sequences.json"
        # Enterprise causal graph (Patient Zero / Blast Radius)
        self.causal_graph = CausalGraph(
            max_nodes=int(self.config.get("graph.max_nodes", 12_000)),
            max_edges=int(self.config.get("graph.max_edges", 40_000)),
            ttl_seconds=float(self.config.get("graph.ttl_seconds", 7200.0)),
        )
        self.boot = boot_id()
        # Health / self-telemetry
        self.health = {
            "events_in": 0,
            "events_dropped": 0,
            "signals_handled": 0,
            "graph_nodes": 0,
            "last_event_ts": 0.0,
            "mode": str(self.config.get("core.mode", "sensor")),
        }

        self._behaviour_save_warned = False
        try:
            if self.behaviour.miner.load(self.behaviour_path):
                self.behaviour.miner._rebuild_parent_stats()
        except Exception:  # pragma: no cover - defensive
            pass
        self._rule_index: dict[str, list[Rule]] = {}
        self._sigma_rule_index: dict[str, list[Rule]] = {}
        self._falco_rule_index: dict[str, list[Rule]] = {}
        self.correlator = Correlator(
            window=float(self.config.get("correlate.window", 900.0)),
            max_incidents=int(self.config.get("correlate.max_incidents", 200)),
            max_alerts_per_incident=int(self.config.get("correlate.max_alerts_per_incident", 200)),
        )
        self.governor = ResourceGovernor(
            float(self.config.get("limits.cpu_percent_target", 2.0))
        )
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._recent_incidents: dict[str, Incident] = {}
        self._recent_alerts: list[Alert] = []
        self.dashboard: Any = None
        self.dispatcher = build_dispatcher(self.config)
        self.baseline = Baseline(
            data_dir / "baseline.json",
            min_observations=int(self.config.get("baseline.min_observations", 3)),
        )
        self.baseline.load()
        self.baseline.learning = bool(self.config.get("baseline.learning", True))
        # The escalated inspection: it looks inside a process when a
        # rule has already found something suspicious.
        self.inspector = DeepInspector()
        self._inspection_times: deque[float] = deque()
        # The response playbooks: what the engine does when a rule
        # fires. Off by default.
        self.responses = ResponseManager(
            self.config, output=self.output, data_dir=data_dir,
            dispatcher=self.dispatcher, inspector=self.inspector)
        # The playbooks are read from the configuration right away: the
        # response tier must be known even when the engine is only
        # asked about a single process.
        self._setup_response()
        # The YARA tier: the binary of a process that was already
        # flagged is matched against the YARA rules.
        self.yara_scanner: FileScanner | None = None
        self.yara_errors: list[str] = []
        self._yara_times: deque[float] = deque()
        self._yara_script_times: deque[float] = deque()
        self._on_alert: list[Callable[[Alert], None]] = []
        self._on_incident: list[Callable[[Incident], None]] = []

    # -- lifecycle ---------------------------------------------------------
    def setup(self) -> None:
        """Resolve the target and construct the collectors."""
        self._check_settings()
        self.targets = resolve_target(
            self.target_spec,
            include_host_network=bool(self.config.get("target.include_host_network", True)),
        )
        host = self.targets[0].host if self.targets else "localhost"
        self.context.host = host
        self.rules = build_rules(self.context)
        self.payload_rules = build_payload_rules(self.context)

        # Sigma rules: the bundled library plus any directory the user
        # points at. They are ordinary rules from here on.
        self.sigma_rules, self.sigma_errors = self._load_sigma_rules()

        # Falco-style rules: the same idea, with macros and lists.
        self.falco_rules, self.falco_errors = self._load_falco_rules()

        # The YARA rules: loaded once, matched on demand.
        self._setup_yara()

        # Hunts: scheduled SQL queries over the telemetry.
        self._setup_hunts()

        # Plugins: collectors, rules, notifiers and enrichers.
        self._setup_plugins()

        # Threat intelligence: local feeds and the optional providers.
        self._setup_intel()

        ignore_loopback = bool(self.config.get("collect.ignore_loopback", True))
        resolve_owner = bool(self.config.get("collect.resolve_process_owner", True))

        for target in self.targets:
            self.net_collectors.append(NetCollector(
                net_root=target.net_root,
                host=host,
                ignore_loopback=ignore_loopback,
                process_index=self.process_index if resolve_owner else None,
            ))

        # High-fidelity tier: raw packet capture with a kernel-side BPF filter.
        if self.config.get("collect.packet_capture", True):
            self._setup_capture(host)

        log_files = [Path(p).expanduser() for p in self.config.get("collect.log_files", [])]
        if self.config.get("collect.container_logs", True):
            log_files.extend(self._container_log_files())
        existing = [p for p in log_files if p.exists()]
        if existing:
            self.log_collectors.append(FileLogCollector(
                existing, host,
                max_lines=int(self.config.get("collect.max_lines_per_cycle", 500)),
                max_line_bytes=int(self.config.get("collect.max_line_bytes", 4096)),
            ))

        if self.config.get("collect.journal", True):
            self.journal = JournalCollector(
                host, units=list(self.config.get("collect.journal_units", []) or [])
            )
            self.journal.start()

        if self.config.get("collect.exec_watch", True):
            self.exec_watcher = ExecWatcher(
                host, scanner=self.proc_scanner,
                collect_kernel_threads=bool(
                    self.config.get("collect.kernel_threads", False)))
        if self.config.get("collect.lineage", True):
            self.lineage = LineageWatcher(host, scanner=self.proc_scanner)

        # The kernel event plane: exact execution events, when the
        # kernel lets us read them.
        if self.config.get("collect.kernel_events", True):
            self.kernel_events = KernelEventCollector(host)
            if self.kernel_events.start():
                self.output("[+] kernel tracepoints active "
                            f"({', '.join(sorted(self.kernel_events.stats()['tracepoints']))})")
            else:
                self.output(f"[!] kernel tracepoints unavailable - "
                            f"{self.kernel_events.error}")
                self.kernel_events = None

        # Phase-1 eBPF / high-fidelity kernel telemetry plane.
        # Preferred over sampling collectors when BCC (or future libbpf)
        # is present and the kernel allows CAP_BPF.
        if self.config.get("collect.ebpf", True):
            self.ebpf = build_ebpf_collector(self.config, host=host)
            if self.ebpf.available:
                self.output("[+] eBPF data plane active "
                            f"(backend={self.ebpf.details.get('bcc') and 'bcc' or 'none'})")
            else:
                reason = self.ebpf.error or self.ebpf.details.get("reason", "unavailable")
                self.output(f"[!] eBPF plane unavailable - {reason}")
                if not self.config.get("collect.ebpf_fallback", True):
                    self.output("[!] ebpf_fallback=false – classic collectors still running")
                # Keep the object for stats / identity lookup even if inactive
            # Give the lineage watcher the high-fidelity identity source
            if self.lineage is not None and self.ebpf is not None:
                self.lineage.identity_provider = self.ebpf.identity

        # The fast PID-allocation watcher catches processes that are born
        # and die between two censuses - the "curl | sh" that lives for
        # eighteen milliseconds would otherwise be invisible.
        if self.proc_scanner.start_trigger():
            self.output(f"[+] pid trigger active "
                        f"({self.proc_scanner.trigger_interval * 1000:.0f} ms)")
        elif not self.proc_scanner.trigger_enabled:
            self.output("[i] pid trigger disabled - short-lived processes "
                        "may be missed between scans")
        else:
            self.output("[!] pid trigger unavailable - short-lived processes "
                        "may be missed between scans")
        self.output(f"[+] AetherPulse ready - target: {', '.join(t.describe() for t in self.targets)}")
        self.output(f"[+] observation tier: {self.capabilities.tier()} | "
                    f"rules: {len(self.rules)} metadata + {len(self.payload_rules)} payload"
                    f" + {len(self.sigma_rules)} sigma + {len(self.falco_rules)} falco")
        self.output(f"[+] data: {self.store.path}")

    def _setup_capture(self, host: str) -> None:
        """Enable raw capture when the host permits it."""
        from ..collectors.capture import PacketCapture
        interface = str(self.config.get("collect.capture_interface", "any"))
        dns_only = bool(self.config.get("collect.capture_dns_only", False))
        self.capture = PacketCapture(interface, dns_only=dns_only)
        if self.capture.start():
            self.bridge = PacketSignalBridge(host)
            self.output(f"[+] raw capture active on {interface}"
                        f"{' (DNS only)' if dns_only else ''}")
        else:
            self.output(f"[!] raw capture unavailable: {self.capture.error}")
            self.output("[!] continuing in metadata-only mode "
                        "(setcap cap_net_raw+ep on the interpreter to enable)")
            self.capture = None
            self.bridge = None

    def _load_sigma_rules(self) -> tuple[list[Any], list[str]]:
        """Load the bundled and the user supplied Sigma rules."""
        if not self.config.get("rules.sigma_enabled", True):
            return [], []
        paths: list[Path] = []
        if self.config.get("rules.sigma_bundled", True):
            paths.append(Path(__file__).resolve().parent.parent / "rulesets" / "sigma")
        for extra in self.config.get("rules.sigma_paths", []) or []:
            paths.append(Path(str(extra)).expanduser())
        try:
            rules, errors = build_sigma_rules(self.context, paths)
        except Exception as exc:  # pragma: no cover - defensive
            return [], [f"sigma: {exc}"]
        for error in errors:
            self.output(f"[!] sigma rule skipped - {error}")
        if rules:
            self.output(f"[+] sigma rules loaded: {len(rules)}")
        return rules, errors

    def _setup_response(self) -> None:
        """Read the response playbooks of the configuration."""
        document = self.config.get("response", {}) or {}
        if not isinstance(document, dict):
            self.output("[!] the response section is not a table - ignored")
            return
        self.responses.load(document)
        if self.responses.playbooks and not self.responses.enabled():
            self.output("[!] the response playbooks are loaded but the "
                        "response tier is disabled - nothing will happen")

    def _setup_yara(self) -> None:
        """Load the YARA rules.

        A rule file that cannot be read is reported: a silently missing
        rule file means detections that quietly stop happening, and
        that is worse than a visible error.
        """
        self.yara_scanner = None
        self.yara_errors = []
        if not self.config.get("collect.yara_enabled", True):
            return
        directories: list[str] = []
        configured = str(self.config.get("collect.yara_rules_dir", "") or "").strip()
        if configured:
            directories.append(configured)
        ruleset = YaraRuleSet.load(directories)
        self.yara_errors = list(ruleset.errors)
        for error in self.yara_errors:
            self.output(f"[!] yara rule skipped - {error}")
        if not ruleset.rules:
            self.output("[!] no yara rules are loaded - the yara tier is off")
            return
        self.yara_scanner = FileScanner(
            ruleset,
            max_bytes=int(self.config.get("collect.yara_max_bytes",
                                           DEFAULT_YARA_MAX_BYTES)),
        )
        self.output(f"[+] yara rules loaded: {len(ruleset)}")

    def _load_falco_rules(self) -> tuple[list[Any], list[str]]:
        """Load the bundled and the user supplied Falco-style rules."""
        if not self.config.get("rules.falco_enabled", True):
            return [], []
        paths: list[Path] = []
        if self.config.get("rules.falco_bundled", True):
            paths.append(Path(__file__).resolve().parent.parent / "rulesets" / "falco")
        for extra in self.config.get("rules.falco_paths", []) or []:
            paths.append(Path(str(extra)).expanduser())
        errors: list[str] = []
        rules: list[Any] = []
        specs: list[Any] = []
        macros: list[Any] = []
        lists: list[Any] = []
        for directory in paths:
            file_rules, file_macros, file_lists, file_errors = load_ruleset(directory)
            specs.extend(file_rules)
            macros.extend(file_macros)
            lists.extend(file_lists)
            errors.extend(file_errors)
        if not specs and not errors:
            return [], []
        warnings: list[str] = []
        try:
            compile_ruleset(specs, macros, lists, warnings)
        except Exception as exc:
            errors.append(f"falco: {exc}")
            return [], errors
        list_map = {item.name: item.items for item in lists}
        macro_map = {item.name: item.condition for item in macros}
        for spec in specs:
            try:
                rules.append(FalcoRule(self.context, spec, macro_map, list_map))
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(f"falco rule '{spec.name}': {exc}")
        for error in errors:
            self.output(f"[!] falco rule skipped - {error}")
        for warning in warnings:
            self.output(f"[!] falco warning - {warning}")
        if rules:
            self.output(f"[+] falco rules loaded: {len(rules)} "
                        f"({len(macros)} macros, {len(lists)} lists)")
        return rules, errors

    def _setup_intel(self) -> None:
        """Load the threat intelligence feeds and providers."""
        if not self.config.get("intel.enabled", False):
            return
        try:
            self.intel = build_enricher(self.config)
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] threat intelligence unavailable - {exc}")
            self.intel = None
            return
        if self.intel is not None:
            feeds = len(self.intel.feeds)
            providers = len([provider for provider in self.intel.providers
                              if provider.enabled])
            self.output(f"[+] threat intelligence ready: {feeds} feed(s), "
                        f"{providers} provider(s)")

    def _setup_plugins(self) -> None:
        """Load the plugins from the configured directories."""
        if not self.config.get("plugins.enabled", True):
            return
        paths = [Path(str(item)).expanduser()
                 for item in (self.config.get("plugins.paths", []) or [])]
        self.plugins.paths = paths
        self.plugins.disabled = {str(name) for name
                                 in (self.config.get("plugins.disabled", []) or [])}
        if not paths:
            return
        self.plugins.load_all()
        for error in self.plugins.errors:
            self.output(f"[!] plugin error - {error}")
        if self.plugins.plugins:
            self.output(f"[+] plugins loaded: {len(self.plugins.plugins)} "
                        f"({self.plugins.summary()})")
            # The rules a plugin brought are ordinary rules from here on.
            self.rules.extend(self.plugins.rules)

    def _setup_hunts(self) -> None:
        """Load the hunts and give them a read-only query connection."""
        if not self.config.get("hunts.enabled", True):
            return
        paths: list[Path] = [Path(__file__).resolve().parent.parent / "rulesets" / "hunts"]
        for extra in self.config.get("hunts.paths", []) or []:
            paths.append(Path(str(extra)).expanduser())
        errors: list[str] = []
        for directory in paths:
            errors.extend(self.hunts.load_directory(directory))
        for error in errors:
            self.output(f"[!] hunt skipped - {error}")
        if not self.hunts.hunts:
            return
        try:
            from ..analysis.query import QueryEngine
            self.hunt_query = QueryEngine(self.store.path, live=False)
            self.hunts.query_engine = self.hunt_query
            self.output(f"[+] hunts loaded: {len(self.hunts.hunts)}")
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] hunts disabled - {exc}")
            self.hunt_query = None
            self.hunts.query_engine = None

    def _collect_plugins(self) -> None:
        """Call the plugin collectors and feed their signals."""
        try:
            signals = self.plugins.collect()
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] plugin collector error: {exc}")
            return
        for sig in signals:
            self._handle_signal(sig)

    def _save_behaviour(self) -> None:
        """Persist the sequence model."""
        try:
            self.behaviour.miner.save(self.behaviour_path)
        except Exception as exc:  # pragma: no cover - defensive
            # The model is an optimisation, not a requirement: a failure
            # must never stop the monitor. It is reported once, though,
            # because a silent failure here means the learning period
            # never pays off.
            if not self._behaviour_save_warned:
                self._behaviour_save_warned = True
                self.output(f"[!] the sequence model could not be saved: {exc}")

    def _run_hunts(self) -> None:
        """Execute the scheduled hunts and handle their matches."""
        if self.hunt_query is None:
            return
        try:
            self.store.commit()
            alerts = self.hunts.tick()
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] hunt error: {exc}")
            return
        for alert in alerts:
            self._handle_alert(alert)

    def _container_log_files(self) -> list[Path]:
        """Log files belonging to the observed containers, if visible."""
        found: list[Path] = []
        for directory in self.config.get("target.container_log_dirs", []) or []:
            base = Path(directory).expanduser()
            if not base.is_dir():
                continue
            for pattern in ("*.log", "**/*.log"):
                for path in base.glob(pattern):
                    if path.is_file():
                        found.append(path)
        return found

    def stop(self) -> None:
        self._stop.set()
        # The pending escalations of the response playbooks must not
        # outlive the engine: a kill that fires after the engine has
        # stopped is a surprise nobody asked for.
        self.responses.stop()
        if self.ebpf is not None:
            try:
                self.ebpf.stop()
            except Exception:
                pass
        if self.kernel_events is not None:
            try:
                self.kernel_events.stop()
            except Exception:
                pass

    # -- callbacks ---------------------------------------------------------
    def on_alert(self, callback: Callable[[Alert], None]) -> None:
        self._on_alert.append(callback)

    def on_incident(self, callback: Callable[[Incident], None]) -> None:
        self._on_incident.append(callback)

    # -- main loop ---------------------------------------------------------
    def run(self, *, duration: float | None = None, once: bool = False) -> None:
        """Run the monitoring loop.

        ``duration`` stops after N seconds; ``once`` performs a single cycle.
        """
        self.setup()
        self._install_signal_handlers()
        socket_interval = float(self.config.get("collect.socket_interval", 2.0))
        log_interval = float(self.config.get("collect.log_interval", 2.0))
        deadline = (time.monotonic() + duration) if duration else None
        next_socket = 0.0
        next_log = 0.0
        next_process = 0.0
        next_packet = 0.0
        # A disabled trigger must not wake the loop up: an infinite
        # deadline keeps it out of the "next wake-up" calculation.
        trigger_on = self.proc_scanner.trigger_enabled
        next_trigger = 0.0 if trigger_on else float("inf")
        next_hunt = 0.0
        next_plugin = 0.0
        last_prune = 0.0
        last_gov = 0.0
        last_rss = 0.0

        try:
            while not self._stop.is_set():
                cycle_start = time.monotonic()
                monotonic_now = cycle_start

                # The fast birth detector. It reads a single small file
                # and only looks at the processes the kernel has just
                # allocated, so it costs almost nothing and catches the
                # processes that die between two censuses.
                if trigger_on and monotonic_now >= next_trigger:
                    try:
                        self.proc_scanner.trigger_tick()
                    except Exception as exc:  # pragma: no cover - defensive
                        self.output(f"[!] pid trigger error: {exc}")
                    next_trigger = monotonic_now + self.proc_scanner.current_interval()

                if monotonic_now >= next_socket:
                    self._collect_network()
                    next_socket = monotonic_now + self.governor.interval(socket_interval)

                if monotonic_now >= next_log:
                    self._collect_logs()
                    next_log = monotonic_now + self.governor.interval(log_interval)

                if monotonic_now >= next_process:
                    self._collect_processes()
                    next_process = monotonic_now + self.governor.interval(
                        float(self.config.get("collect.process_interval", 0.15)))

                if self.capture is not None and monotonic_now >= next_packet:
                    self._collect_packets()
                    next_packet = monotonic_now + self.governor.interval(0.25)

                if monotonic_now - last_prune > 300:
                    self.store.prune()
                    self.baseline.save()
                    self.behaviour.graph.prune()
                    self.behaviour.miner.prune()
                    self.behaviour.prune_ancestry()
                    self._save_behaviour()
                    last_prune = monotonic_now

                # The hunts: scheduled SQL queries over the telemetry.
                if monotonic_now >= next_hunt:
                    self._run_hunts()
                    next_hunt = monotonic_now + 60.0

                # The plugin collectors: the engine knows nothing about
                # them, so they are called on their own schedule.
                if self.plugins.collectors and monotonic_now >= next_plugin:
                    self._collect_plugins()
                    next_plugin = monotonic_now + 10.0

                self.stats.cycles += 1
                # The bookkeeping is sampled, not computed every cycle:
                # the loop wakes up often, and each extra syscall would
                # cost more than the detection it supports.
                if monotonic_now - last_gov >= 0.5:
                    self.stats.cpu_percent = self.governor.sample()
                    self.stats.cpu_average = self.governor.average_percent
                    # The process watcher obeys the same budget. The
                    # fast trigger is the one thing the loop cannot
                    # simply skip, so when the engine is over its CPU
                    # target it is the trigger that gives way.
                    self.proc_scanner.throttle = self.governor.throttle
                    last_gov = monotonic_now
                if monotonic_now - last_rss >= 2.0:
                    self.stats.rss_mb = self._rss_mb()
                    self.stats.incidents = len(self.correlator.incidents())
                    last_rss = monotonic_now

                if once:
                    break
                if deadline and time.monotonic() >= deadline:
                    break

                sleep_for = 0.2
                upcoming = min(next_socket, next_log, next_process, next_trigger)
                if self.capture is not None:
                    upcoming = min(upcoming, next_packet)
                remaining = upcoming - time.monotonic()
                if remaining > 0:
                    sleep_for = min(sleep_for, remaining)
                # A plain sleep is cheaper than waiting on a condition
                # variable, and the loop now wakes up often enough that
                # the difference adds up.
                stop_at = time.monotonic() + max(sleep_for, 0.002)
                while not self._stop.is_set():
                    left = stop_at - time.monotonic()
                    if left <= 0:
                        break
                    time.sleep(min(left, 0.05))
        finally:
            self.store.commit()
            self.baseline.save()
            self._save_behaviour()
            if self.capture is not None:
                self.capture.stop()
            if self.journal:
                self.journal.stop()
            self.proc_scanner.stop_trigger()
            self.dispatcher.close()
            self.plugins.teardown()
            if self.hunt_query is not None:
                try:
                    self.hunt_query.close()
                except Exception:  # pragma: no cover - defensive
                    pass
            self.store.close()

    def _install_signal_handlers(self) -> None:
        def handler(signum, frame):  # pragma: no cover - signal path
            self._stop.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass

    @staticmethod
    def _rss_mb() -> float:
        try:
            with open("/proc/self/status") as handle:
                for line in handle:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1]) / 1024
        except OSError:
            pass
        return 0.0

    # -- collection --------------------------------------------------------
    def _collect_network(self) -> None:
        for collector in self.net_collectors:
            try:
                signals, _flows = collector.sample()
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] network collector error: {exc}")
                continue
            for sig in signals:
                self._handle_signal(sig)

    def _collect_logs(self) -> None:
        for collector in self.log_collectors:
            try:
                signals = collector.poll()
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] log collector error: {exc}")
                continue
            for sig in signals:
                self._handle_signal(sig)
        if self.journal:
            try:
                for signal in self.journal.poll():
                    self._handle_signal(signal)
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] journal collector error: {exc}")

    def _collect_processes(self) -> None:
        # One scan feeds every process consumer. The engine owns the
        # scanner, so it performs the refresh exactly once per cycle.
        try:
            self.proc_scanner.refresh()
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] process scan error: {exc}")
            return

        # The socket-owner index reuses the scan instead of walking
        # ``/proc`` a second time.
        try:
            self.process_index.set_records(self.proc_scanner.records)
        except Exception:  # pragma: no cover - defensive
            pass

        # The lineage watcher reads the events without consuming them, so
        # the execution watcher still sees the same set below.
        if self.lineage:
            try:
                lineage_signals = self.lineage.poll()
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] lineage watcher error: {exc}")
                lineage_signals = []
            for sig in lineage_signals:
                self._handle_signal(sig)

        if self.exec_watcher:
            try:
                exec_signals = self.exec_watcher.poll()
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] exec watcher error: {exc}")
                exec_signals = []
            for sig in exec_signals:
                self._handle_signal(sig)

        # High-fidelity kernel plane (perf tracepoints + eBPF).
        # These are the primary source of process_exec / process_fork
        # when the host supports them; the /proc scanners remain as
        # fallback and for enrichment.
        if self.kernel_events is not None:
            try:
                for sig in self.kernel_events.poll():
                    self._handle_signal(sig)
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] kernel_events error: {exc}")

        if self.ebpf is not None and self.ebpf.available:
            try:
                for sig in self.ebpf.poll():
                    self._handle_signal(sig)
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] ebpf collector error: {exc}")

        # Reclaim the events every consumer has already seen. The
        # watchers keep their own cursor, so nothing is lost.
        cursors = [w.cursor for w in (self.exec_watcher, self.lineage) if w]
        if cursors:
            self.proc_scanner.prune(min(cursors))

        # The snapshot is complete now: the behavioural engine can chain
        # the processes parents-first.
        try:
            self.behaviour.flush()
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] behaviour engine error: {exc}")

    def _collect_packets(self) -> None:
        """Read raw packets and feed them to the payload-tier rules."""
        if self.capture is None or self.bridge is None:
            return
        try:
            packets = self.capture.poll()
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] capture error: {exc}")
            return
        if not packets:
            return
        for sig in self.bridge.convert(packets):
            self.stats.signals += 1
            if self.config.get("core.store_signals", True):
                self.store.insert_signal(
                    sig, store_raw=bool(self.config.get("core.store_raw_lines", True))
                )
            for rule in self.payload_rules:
                try:
                    alert = rule.evaluate(sig)
                except Exception as exc:  # pragma: no cover - defensive
                    self.output(f"[!] payload rule {rule.name} error: {exc}")
                    continue
                if alert is not None:
                    self._handle_alert(alert)

    # -- processing --------------------------------------------------------
    def _handle_signal(self, signal: Signal) -> None:
        self.health["signals_handled"] = self.health.get("signals_handled", 0) + 1
        self.health["last_event_ts"] = signal.ts or 0.0
        try:
            event = signal_to_event(signal, boot=getattr(self, "boot", None))
            self.causal_graph.ingest_event(event)
            self.health["events_in"] = self.health.get("events_in", 0) + 1
            self.health["graph_nodes"] = len(self.causal_graph.nodes)
        except Exception:
            pass
        self.stats.signals += 1
        # A process that runs a script is the usual shape of a Linux
        # dropper, and the command line of a script says nothing about
        # what it does. The YARA rules look at the content.
        if signal.category == "process" and signal.action in ("process_start",
                                                               "process_exec"):
            self._maybe_yara_script(signal)
        if self.config.get("core.store_signals", True):
            self.store.insert_signal(
                signal, store_raw=bool(self.config.get("core.store_raw_lines", True))
            )
        # Feed the behavioural baseline before the rules so that the first
        # sighting of a peer is learned rather than reported.
        self.baseline.observe(signal)
        for rule in self._rules_for(signal.category):
            try:
                alert = rule.evaluate(signal)
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] rule {rule.name} error: {exc}")
                continue
            if alert is not None:
                self._handle_alert(alert)
        for rule in self._sigma_rules_for(signal.category):
            try:
                alert = rule.evaluate(signal)
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] sigma rule {rule.name} error: {exc}")
                continue
            if alert is not None:
                self._handle_alert(alert)
        for rule in self._falco_rules_for(signal.category):
            try:
                alert = rule.evaluate(signal)
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] falco rule {rule.name} error: {exc}")
                continue
            if alert is not None:
                self._handle_alert(alert)
        self._check_baseline(signal)

    def _rules_for(self, category: str) -> list[Rule]:
        """The rules that can fire on a category of signal."""
        cached = self._rule_index.get(category)
        if cached is None:
            cached = [rule for rule in self.rules
                      if not rule.categories or category in rule.categories]
            if self.behaviour.enabled:
                cached.append(self.sequence_rule)  # type: ignore[arg-type]
            self._rule_index[category] = cached
        return cached

    def _sigma_rules_for(self, category: str) -> list[Rule]:
        cached = self._sigma_rule_index.get(category)
        if cached is None:
            cached = [rule for rule in self.sigma_rules
                      if not rule.categories or category in rule.categories]
            self._sigma_rule_index[category] = cached
        return cached

    def _falco_rules_for(self, category: str) -> list[Rule]:
        cached = self._falco_rule_index.get(category)
        if cached is None:
            cached = [rule for rule in self.falco_rules
                      if not rule.categories or category in rule.categories]
            self._falco_rule_index[category] = cached
        return cached

    def _check_baseline(self, signal: Signal) -> None:
        """Raise an alert when the signal deviates from the learned profile."""
        if not self.config.get("baseline.enabled", True):
            return
        try:
            findings = self.baseline.evaluate(signal)
        except Exception:  # pragma: no cover - defensive
            return
        for finding in findings:
            alert = Alert(
                rule="baseline_deviation",
                title=finding["title"],
                description=finding["description"],
                severity=Severity(finding.get("severity", "low")),
                ts=signal.ts,
                stage=Stage.PATH,
                score=float(finding.get("score", 20.0)),
                entities={**signal.entities, **finding.get("entities", {})},
                evidence=[{"ts": signal.ts, "kind": finding["kind"],
                           "raw": signal.raw[:200]}],
                recommendation=(
                    "Compare this deviation with the change calendar; if it is unexpected, "
                    "investigate the host and the source."
                ),
                mitre=["T1071"],
            )
            self._handle_alert(alert)

    def _check_settings(self) -> None:
        """Report the settings that cannot be understood.

        A typo in a configuration value must not silently change what
        the engine does - especially not the thresholds that decide
        when a process is inspected.
        """
        threshold = str(self.config.get("collect.deep_inspect_severity",
                                         DEFAULT_INSPECT_SEVERITY)).lower()
        if threshold not in _SEVERITY_LADDER:
            self.output(
                f"[!] collect.deep_inspect_severity is '{threshold}', which is "
                f"not a severity - using '{DEFAULT_INSPECT_SEVERITY}' instead "
                "(info, low, medium, high, critical)")
        target = str(self.config.get("target.spec", "local"))
        known_targets = ("local", "auto", "pid:", "docker:", "podman:", "ns:")
        if not any(target.startswith(prefix) for prefix in known_targets):
            self.output(f"[!] target.spec is '{target}', which is not a known "
                        "target - use local, auto, pid:<n>, docker:<name>, "
                        "podman:<name> or ns:<path>")

    def _maybe_escalate(self, alert: Alert) -> None:
        """Look inside the process an alert is about.

        The inspection is expensive - it reads the memory maps, the
        file descriptors and the environment of a process - so it only
        happens when a rule has already found something serious, and
        only once per process in a while.

        It happens **immediately**, not on the next cycle: the process
        that did something suspicious is often gone within milliseconds,
        and a process that no longer exists cannot be inspected.
        """
        if not self.config.get("collect.deep_inspect", True):
            return
        pid = alert.entities.get("pid")
        if not pid:
            return
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return
        if pid <= 0:
            return
        threshold = str(self.config.get("collect.deep_inspect_severity",
                                         DEFAULT_INSPECT_SEVERITY))
        if not _severity_at_least(alert.severity, threshold):
            return
        cooldown = float(self.config.get("collect.deep_inspect_cooldown", 300.0))
        if not self.inspector.should_inspect(pid, cooldown=cooldown):
            return
        if not self._inspection_budget():
            return
        try:
            report = self.inspector.inspect(pid, host=self.context.host)
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] inspection of pid {pid} failed: {exc}")
            return
        if not report.ok:
            # The process is already gone. Nothing to look inside.
            return
        self.stats.inspections += 1
        signal = report.to_signal()
        # The inspection belongs to the incident of the alert that
        # triggered it, so the correlation keeps the two together.
        signal.entities["escalated_from"] = alert.rule
        self._handle_signal(signal)

    def _maybe_yara_script(self, signal: Signal) -> None:
        """Scan the script a process runs.

        On a Linux host the usual dropper is a script, and the command
        line of a script says nothing about what it does - the payload
        is in the content. The YARA rules look there.

        The cost is kept in check in four ways: only the interpreters
        that take a script are looked at, only a small file is read,
        the result is remembered per file, and the number of scripts
        scanned in a minute is limited.
        """
        if self.yara_scanner is None:
            return
        if not self.config.get("collect.yara_scripts", True):
            return
        if signal.attrs.get("initial"):
            # The census at startup reports what is already running.
            # Those processes are not new, and their scripts were
            # scanned when they started.
            return
        exe = str(signal.entities.get("exe", "") or "")
        interpreter = Path(exe).name if exe else ""
        cmdline = str(signal.entities.get("cmdline", "") or "")
        if not cmdline:
            return
        try:
            parts = shlex.split(cmdline)
        except ValueError:
            parts = cmdline.split()
        if not parts:
            return
        script = ""
        if interpreter in SCRIPT_INTERPRETERS:
            # "bash /tmp/dropper.sh" - the script is the first
            # argument that is not an option.
            for token in parts[1:]:
                if not token or token.startswith("-"):
                    continue
                script = token
                break
        elif not exe and parts[0].startswith("/"):
            # The process is already gone, so its interpreter is
            # unknown. Only a file that announces itself as a script
            # is looked at.
            script = parts[0]
        if not script:
            return
        target = Path(script)
        try:
            size = target.stat().st_size
        except OSError:
            return
        limit = int(self.config.get("collect.yara_script_max_bytes", 65536))
        if size <= 0 or size > limit:
            return
        if not self._yara_script_budget():
            return
        try:
            matches = self.yara_scanner.scan_script(
                target, limit=limit, require_shebang=not exe)
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] yara scan of {script} failed: {exc}")
            return
        self.stats.yara_scans += 1
        if not matches:
            return
        self._emit_yara_signal(matches, path=script, signal=signal)

    def _yara_script_budget(self) -> bool:
        """Whether another script scan fits in the rate limit."""
        limit = int(self.config.get("collect.yara_script_max_per_minute", 120))
        if limit <= 0:
            return False
        moment = time.monotonic()
        while self._yara_script_times and moment - self._yara_script_times[0] > 60.0:
            self._yara_script_times.popleft()
        if len(self._yara_script_times) >= limit:
            return False
        self._yara_script_times.append(moment)
        return True

    def _yara_candidates(self, alert: Alert) -> list[str]:
        """The files worth matching against the YARA rules.

        The binary of the process is the obvious candidate. But on a
        Linux host the usual dropper is a **script**, and the binary of
        the interpreter that runs it says nothing about the payload -
        so the script is scanned as well.
        """
        candidates: list[str] = []
        exe = str(alert.entities.get("exe", "") or "")
        if exe:
            candidates.append(exe)
        cmdline = str(alert.entities.get("cmdline", "") or "")
        if cmdline:
            try:
                parts = shlex.split(cmdline)
            except ValueError:
                parts = cmdline.split()
            # The first two tokens are enough: the program and, for a
            # script, the script itself.
            for token in parts[:2]:
                if not token or token.startswith("-"):
                    continue
                if token in candidates:
                    continue
                candidates.append(token)
        return candidates

    def _maybe_yara_scan(self, alert: Alert) -> None:
        """Match the binary of a flagged process against the YARA rules.

        This is the third view of the same process: the command line
        says *what was run*, the inspection says *what is inside it*,
        and the YARA rules say *what the binary looks like*.

        The cost is bounded twice over. The scan only happens for an
        alert that is already serious, and the binary is remembered by
        its path, its size and its modification time - so the same
        file is never read twice.
        """
        if self.yara_scanner is None:
            return
        if alert.rule == "yara_match":
            # A YARA match must not trigger another YARA scan.
            return
        threshold = str(self.config.get("collect.yara_severity", "medium"))
        if not _severity_at_least(alert.severity, threshold):
            return
        pid = alert.entities.get("pid")
        try:
            pid = int(pid) if pid else 0
        except (TypeError, ValueError):
            pid = 0
        candidates = self._yara_candidates(alert)
        if not candidates and pid > 0:
            executable = executable_of(pid)
            if executable:
                candidates.append(executable)
        if not candidates:
            return
        matched: list[tuple[str, Any]] = []
        for path in candidates:
            target = Path(path)
            try:
                if not target.is_file():
                    continue
            except OSError:
                continue
            if not self._yara_budget():
                break
            try:
                matches = self.yara_scanner.scan(target)
            except OSError:
                continue
            except Exception as exc:  # pragma: no cover - defensive
                self.output(f"[!] yara scan of {path} failed: {exc}")
                continue
            self.stats.yara_scans += 1
            if matches:
                matched.append((path, matches))
        if not matched:
            return
        self._emit_yara_signal(matched, path="",
                               signal=None, pid=pid, entities=alert.entities)

    def _emit_yara_signal(self, matched: Any, *, path: str,
                          signal: Signal | None, pid: int = 0,
                          entities: dict[str, Any] | None = None) -> None:
        """Turn a set of YARA matches into a signal the rules can see."""
        if isinstance(matched, list) and matched and isinstance(matched[0], tuple):
            sources = [str(item[0]) for item in matched]
            matches = [entry for item in matched for entry in item[1]]
        else:
            sources = [path]
            matches = list(matched)
        source_entities = dict(entities or {})
        if signal is not None:
            source_entities = dict(signal.entities)
            source_entities.update(entities or {})
        entries = []
        worst = "medium"
        for source, match in zip(sources, matches, strict=False):
            entry = match.to_dict()
            entry["severity"] = severity_of(match)
            entry["path"] = source
            entries.append(entry)
            if (_SEVERITY_LADDER.get(entry["severity"], 2)
                    > _SEVERITY_LADDER.get(worst, 2)):
                worst = entry["severity"]
        names = [str(entry["rule"]) for entry in entries]
        try:
            severity = Severity(worst)
        except ValueError:
            severity = Severity.MEDIUM
        result = Signal(
            ts=now(),
            collector="yara",
            host=self.context.host,
            category="malware",
            action="yara_match",
            stage_hint=Stage.PATH,
            severity_hint=severity,
            entities={
                "pid": pid or source_entities.get("pid", 0),
                "process": source_entities.get("process", ""),
                "exe": str(source_entities.get("exe", "") or (sources[0] if sources else "")),
                "user": source_entities.get("user", ""),
                "src_ip": source_entities.get("src_ip", ""),
                "dst_ip": source_entities.get("dst_ip", ""),
            },
            attrs={"matches": entries,
                   "severity": worst,
                   "paths": sources,
                   "escalated_from": (signal.action if signal is not None
                                      else source_entities.get("escalated_from", ""))},
            raw=(f"yara: {len(entries)} rule(s) matched "
                 + ", ".join(sources) + ": " + ", ".join(names)),
        )
        self._handle_signal(result)

    def _yara_budget(self) -> bool:
        """Whether another binary scan fits in the rate limit."""
        limit = int(self.config.get("collect.yara_max_scans_per_minute", 30))
        if limit <= 0:
            return False
        moment = time.monotonic()
        while self._yara_times and moment - self._yara_times[0] > 60.0:
            self._yara_times.popleft()
        if len(self._yara_times) >= limit:
            return False
        self._yara_times.append(moment)
        return True

    def _inspection_budget(self) -> bool:
        """Whether another inspection fits in the rate limit.

        The limit protects the host: a storm of alerts must not turn
        into a storm of process inspections.
        """
        limit = int(self.config.get("collect.deep_inspect_max_per_minute", 30))
        if limit <= 0:
            return False
        moment = time.monotonic()
        while self._inspection_times and moment - self._inspection_times[0] > 60.0:
            self._inspection_times.popleft()
        if len(self._inspection_times) >= limit:
            return False
        self._inspection_times.append(moment)
        return True

    def _handle_alert(self, alert: Alert) -> None:
        # The enrichers add context before the alert is stored, so the
        # enrichment is part of the evidence.
        if self.plugins.plugins:
            try:
                extra = self.plugins.enrich(alert)
            except Exception:  # pragma: no cover - defensive
                extra = {}
            if extra:
                alert.entities.update(extra)
                alert.evidence.append({
                    "kind": "enrichment",
                    "name": "plugin",
                    "selection": ", ".join(
                        f"{key}={value}" for key, value in extra.items()),
                })
        # The threat intelligence says whether the other end of the
        # communication is known to be hostile.
        if self.intel is not None:
            try:
                intelligence = self.intel.enrich_alert(alert)
            except Exception:  # pragma: no cover - defensive
                intelligence = {}
            if intelligence:
                alert.entities.update(intelligence)
                alert.evidence.append({
                    "kind": "threat_intel",
                    "name": str(intelligence.get("intel_verdict", "")),
                    "selection": (f"{intelligence.get('intel_indicators', '')} "
                                  f"[{intelligence.get('intel_sources', '')}]"),
                })
        self.stats.alerts += 1
        self.store.insert_alert(alert)
        # Something interesting just happened: watch the PID counter
        # faster for a moment, so a follow-up process that lives only
        # milliseconds is still caught.
        self.proc_scanner.set_burst(5.0)
        self._recent_alerts.append(alert)
        if len(self._recent_alerts) > 500:
            self._recent_alerts.pop(0)
        try:
            self.dispatcher.alert(alert)
        except Exception:  # pragma: no cover - notification must never break detection
            pass
        if self.plugins.plugins:
            try:
                self.plugins.notify(alert)
            except Exception:  # pragma: no cover - defensive
                pass
        self.output(
            f"[{alert.severity.value.upper():<8}] {alert.rule}: {alert.title} "
            f"({alert.entities.get('src_ip', '-')} -> {alert.entities.get('dst_ip', '-')})"
        )
        # A serious alert about a process is a reason to look inside
        # that process: the metadata tier cannot tell a strange command
        # line from an actual intrusion.
        self._maybe_escalate(alert)
        # And the binary of the process is matched against the YARA
        # rules: the metadata tier cannot tell a strange command line
        # from an actual intrusion.
        self._maybe_yara_scan(alert)
        for callback in self._on_alert:
            try:
                callback(alert)
            except Exception:  # pragma: no cover - user callback
                pass

        incident = self.correlator.add_alert(alert)
        if incident is not None:
            previous = self._recent_incidents.get(incident.id)
            self._recent_incidents[incident.id] = incident
            self.store.upsert_incident(incident)
            if previous is None or previous.severity != incident.severity or \
                    len(incident.alerts) != len(previous.alerts):
                self.output(
                    f"[INCIDENT {incident.severity.value.upper()}] {incident.id} "
                    f"{incident.title} ({len(incident.alerts)} alerts)"
                )
                try:
                    self.dispatcher.incident(incident)
                except Exception:  # pragma: no cover
                    pass
                for callback in self._on_incident:
                    try:
                        callback(incident)
                    except Exception:  # pragma: no cover - user callback
                        pass
        # The response: what the engine does about the alert. It runs
        # last, so that the incident it acts on already exists.
        self._run_response(alert, incident)

    def _run_response(self, alert: Alert, incident: Incident | None) -> None:
        """Run the playbooks that apply to an alert."""
        if not self.responses.enabled():
            return
        try:
            records = self.responses.run(alert, incident)
        except Exception as exc:  # pragma: no cover - defensive
            self.output(f"[!] the response failed: {exc}")
            return
        for record in records:
            try:
                self.store.insert_response(record)
            except Exception:  # pragma: no cover - defensive
                pass
            if record.status == "skipped":
                continue
            self.output(f"[RESPONSE {record.status.upper()}] "
                        f"{record.playbook}: {record.action} - {record.detail}")
        if records and incident is not None:
            # The incident changed: the annotation and the tags belong
            # to it.
            try:
                self.store.upsert_incident(incident)
            except Exception:  # pragma: no cover - defensive
                pass

    # -- reporting ---------------------------------------------------------
    def current_incidents(self) -> list[Incident]:
        return self.correlator.incidents()

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        """The most recent alerts, newest first."""
        alerts = [alert.to_dict() for alert in self._recent_alerts]
        alerts.reverse()
        return alerts[:limit]

    def start_dashboard(self, host: str = "127.0.0.1", port: int = 8787,
                        token: str = "") -> str:
        """Start the live web dashboard. Returns its URL."""
        from ..ui.dashboard import Dashboard

        def provider() -> tuple[dict[str, Any], list[Incident], list[dict[str, Any]]]:
            return self.status(), self.current_incidents(), self.recent_alerts()

        self.dashboard = Dashboard(host, port, token)
        self.dashboard.start(provider, self._dashboard_services())
        return self.dashboard.url

    def _dashboard_services(self) -> dict[str, Any]:
        """The services the dashboard can call.

        The dashboard is a read-only window on the engine: it can run
        a query, translate a question, generate the story of an
        incident, show the behavioural graph and list the hunts. None
        of it can change the state of the engine.
        """
        from ..analysis.nlquery import suggest as suggest_questions
        from ..analysis.nlquery import translate as translate_question
        from ..analysis.query import QueryEngine
        from ..response.story import StoryBuilder

        query_lock = threading.Lock()
        query_engine: dict[str, Any] = {}

        def service_query(sql: str, params: Any = None) -> dict[str, Any]:
            sql = (sql or "").strip()
            if not sql:
                return {"sql": "", "error": "the query is empty",
                        "result": None}
            with query_lock:
                engine = query_engine.get("engine")
                if engine is None:
                    engine = QueryEngine(self.store.path, live=False)
                    engine.connect()
                    query_engine["engine"] = engine
                try:
                    result = engine.run(sql, list(params or ()))
                except Exception as exc:
                    return {"sql": sql, "error": str(exc), "result": None}
            return {
                "sql": result.sql or sql,
                "error": result.error,
                "result": {
                    "columns": result.columns,
                    "rows": [list(row) for row in result.rows],
                    "elapsed_ms": result.elapsed_ms,
                    "truncated": result.truncated,
                },
            }

        def service_nlquery(question: str) -> dict[str, Any]:
            question = (question or "").strip()
            if not question:
                return {"error": "the question is empty"}
            translation = translate_question(question)
            payload = service_query(translation.sql, translation.params)
            payload["question"] = question
            payload["explanation"] = translation.explanation
            payload["confidence"] = translation.confidence
            payload["hints"] = list(suggest_questions(question))
            return payload

        def service_story(incident_id: str) -> dict[str, Any]:
            incident_id = (incident_id or "").strip()
            for incident in self.current_incidents():
                if not incident_id or incident.id.startswith(incident_id):
                    story = incident.story or StoryBuilder().build(incident).to_dict()
                    return {"incident_id": incident.id, "story": story}
            return {"error": f"no incident matches '{incident_id}'"}

        def service_graph() -> dict[str, Any]:
            graph = self.behaviour.graph.to_dict()
            graph["dot"] = self.behaviour.graph.to_dot()
            graph["attack_paths"] = self.behaviour.attack_paths(limit=20)
            return {"graph": graph}

        def service_hunts() -> dict[str, Any]:
            return {"hunts": self.hunts.to_dict()}

        return {
            "query": service_query,
            "nlquery": service_nlquery,
            "story": service_story,
            "graph": service_graph,
            "hunts": service_hunts,
        }

    def stop_dashboard(self) -> None:
        if self.dashboard is not None:
            self.dashboard.stop()
            self.dashboard = None

    def status(self) -> dict[str, Any]:
        data = self.stats.as_dict()
        data["targets"] = [t.describe() for t in self.targets]
        data["rules"] = ([r.name for r in self.rules] + [r.name for r in self.sigma_rules]
                         + [r.name for r in self.falco_rules]
                         + [r.name for r in self.payload_rules])
        data["db_mb"] = round(self.store.size_mb(), 2)
        data["throttle"] = round(self.governor.throttle, 2)
        data["tier"] = self.capabilities.tier()
        data["process_scan"] = self.proc_scanner.stats()
        data["behaviour"] = self.behaviour.stats()
        if self.hunts.hunts:
            data["hunts"] = self.hunts.summary()
        if self.capture is not None:
            data["capture"] = self.capture.stats()
        return data
