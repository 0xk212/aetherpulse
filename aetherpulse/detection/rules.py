"""Detection rules - the behavioural reasoning layer.

Each rule is a small, independent state machine that consumes normalised
:class:`Signal` objects and emits :class:`Alert` objects when it sees a
pattern worth reporting.

Rules are deliberately *evidence bearing*: an alert without proof is noise,
so every rule keeps the concrete observations that triggered it.
"""

from __future__ import annotations

import math
import re
import statistics
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, ClassVar

from ..core.models import Alert, Severity, Signal, Stage

#: The severity ladder, used when an alert has to take the severity of
#: the worst of its findings.
_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def shannon_entropy(text: str) -> float:
    """Per-character entropy of a string (bits)."""
    if not text:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for char in text:
        counts[char] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mean_absolute_deviation(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = statistics.fmean(values)
    return statistics.fmean(abs(v - mean) for v in values)


@dataclass(slots=True)
class RuleContext:
    """Shared state available to all rules."""

    host: str
    config: Any = None
    baseline: dict[str, Any] = field(default_factory=dict)

    def option(self, rule_name: str, key: str, default: Any = None) -> Any:
        if self.config is None:
            return default
        block = self.config.rule(rule_name)
        value = block.get(key, default)
        return default if value is None else value

    def enabled(self, rule_name: str) -> bool:
        if self.config is None:
            return True
        return self.config.rule_enabled(rule_name)


class Rule:
    """Base class for detection rules."""

    name = "base"
    severity = Severity.MEDIUM
    stage = Stage.PATH
    description = ""
    recommendation = ""
    mitre: tuple[str, ...] = ()
    #: The signal categories this rule can possibly fire on. An empty
    #: tuple means "any category" - the engine uses this to avoid
    #: evaluating every rule against every signal.
    categories: tuple[str, ...] = ()

    def __init__(self, context: RuleContext) -> None:
        self.context = context
        self.reset()

    def reset(self) -> None:
        """Clear per-run state."""

    def evaluate(self, signal: Signal) -> Alert | None:
        raise NotImplementedError

    # -- alert helper ------------------------------------------------------
    def alert(self, signal: Signal, title: str, description: str, *,
              severity: Severity | None = None, stage: Stage | None = None,
              score: float = 0.0, entities: dict[str, Any] | None = None,
              evidence: list[dict[str, Any]] | None = None) -> Alert:
        merged = dict(signal.entities)
        merged.update(entities or {})
        return Alert(
            rule=self.name,
            title=title,
            description=description,
            severity=severity or self.severity,
            ts=signal.ts,
            stage=stage or self.stage,
            score=score,
            entities=merged,
            evidence=evidence or [],
            recommendation=self.recommendation,
            mitre=list(self.mitre),
        )


# --------------------------------------------------------------------------
# process inspection rules
# --------------------------------------------------------------------------
class ProcessInjectionRule(Rule):
    """Detects injected code, using the escalated process inspection.

    The metadata tier cannot see inside a process. When a rule flags a
    process, the engine inspects it - its memory maps, its file
    descriptors, its environment - and this rule turns the result into
    an alert. The findings that count as an injection are the ones
    that have no innocent explanation: a private mapping that is
    writable and executable at the same time, an executable mapping
    with no file behind it, an anonymous memory file, a deleted binary
    that is still running, or a loader variable that redirects the
    libraries of the process.
    """

    name = "process_injection"
    categories = ("memory",)
    severity = Severity.CRITICAL
    stage = Stage.PATH
    description = "A process was found to run injected or hijacked code."
    recommendation = ("Capture the process memory for analysis, compare the "
                      "process with the binary on disk, and check the host "
                      "for the delivery mechanism.")
    mitre = ("T1055", "Process Injection")

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "process_inspected":
            return None
        findings = list(signal.attrs.get("findings", []) or [])
        injections = [finding for finding in findings
                      if finding.get("category") == "injection"]
        if not injections:
            return None
        names = [finding.get("name", "?") for finding in injections]
        details = "; ".join(finding.get("detail", "") for finding in injections)
        return self.alert(
            signal,
            title=f"Injected code in process {signal.entities.get('pid')}",
            description=(f"The inspection of pid {signal.entities.get('pid')} "
                         f"({signal.entities.get('process', '?')}) found "
                         f"{len(injections)} sign(s) of injected code: {details}"),
            severity=Severity.CRITICAL,
            score=min(100.0, 80.0 + 5.0 * len(injections)),
            entities={"pid": signal.entities.get("pid"),
                      "process": signal.entities.get("process"),
                      "injection_findings": names},
            evidence=[{"kind": "inspection", "name": finding.get("name", "?"),
                       "selection": finding.get("detail", ""),
                       "evidence": finding.get("evidence", {})}
                      for finding in injections],
        )


class ProcessArtifactRule(Rule):
    """Detects the artefacts of an intrusion that are not injections.

    A process that is being traced, that holds a deleted file open or
    that runs out of a temporary directory is not necessarily injected,
    but it is not normal either. These findings are reported at a lower
    severity, because they have legitimate explanations.
    """

    name = "process_suspicious_artifacts"
    categories = ("memory",)
    severity = Severity.MEDIUM
    stage = Stage.PATH
    description = "A flagged process holds artefacts that are unusual for its role."
    recommendation = ("Check whether the process is expected to be traced or "
                      "to hold such files; if not, look for the process that "
                      "put them there.")
    mitre = ("T1070", "Indicator Removal")

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "process_inspected":
            return None
        findings = list(signal.attrs.get("findings", []) or [])
        # The injections have their own rule; this one takes the rest.
        others = [finding for finding in findings
                  if finding.get("category") != "injection"]
        if not others:
            return None
        names = [finding.get("name", "?") for finding in others]
        details = "; ".join(finding.get("detail", "") for finding in others)
        # The alert is as severe as its worst finding - never more.
        severity = Severity.MEDIUM
        for finding in others:
            try:
                candidate = Severity(str(finding.get("severity", "medium")))
            except ValueError:
                candidate = Severity.MEDIUM
            if _SEVERITY_ORDER.get(candidate, 0) > _SEVERITY_ORDER.get(severity, 0):
                severity = candidate
        return self.alert(
            signal,
            title=f"Suspicious artefacts in process {signal.entities.get('pid')}",
            description=(f"The inspection of pid {signal.entities.get('pid')} "
                         f"({signal.entities.get('process', '?')}) found: {details}"),
            severity=severity,
            score=min(90.0, 30.0 + 10.0 * len(others)),
            entities={"pid": signal.entities.get("pid"),
                      "process": signal.entities.get("process"),
                      "artifact_findings": names},
            evidence=[{"kind": "inspection", "name": finding.get("name", "?"),
                       "selection": finding.get("detail", ""),
                       "evidence": finding.get("evidence", {})}
                      for finding in others],
        )


# --------------------------------------------------------------------------
# the YARA tier
# --------------------------------------------------------------------------
class YaraMatchRule(Rule):
    """Turns a YARA match into an alert.

    The YARA engine is a matcher, not a judge: it says "these bytes
    look like this". This rule gives the verdict its weight - the
    severity comes from the metadata of the rule that matched, and the
    evidence keeps the offsets of the strings that fired, so the
    analyst can look at the bytes themselves.
    """

    name = "yara_match"
    categories = ("malware",)
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "A binary matched a YARA rule."
    recommendation = ("Treat the binary as hostile until proven otherwise: "
                      "quarantine it, compare its hash with the known good "
                      "copies of the same package, and look for the process "
                      "that started it.")
    mitre = ("T1027", "Obfuscated Files or Information")

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "yara_match":
            return None
        matches = list(signal.attrs.get("matches", []) or [])
        if not matches:
            return None
        severity = Severity.MEDIUM
        for match in matches:
            try:
                candidate = Severity(str(match.get("severity", "medium")))
            except ValueError:
                candidate = Severity.MEDIUM
            if _SEVERITY_ORDER.get(candidate, 0) > _SEVERITY_ORDER.get(severity, 0):
                severity = candidate
        names = [str(match.get("rule", "?")) for match in matches]
        first = matches[0]
        paths = [str(match.get("path", "") or "") for match in matches]
        paths = [path for path in paths if path]
        where = paths[0] if paths else str(signal.entities.get("exe") or "a binary")
        description = str(first.get("description", "") or "")
        mitre: list[str] = []
        raw_mitre = str(first.get("mitre", "") or "")
        if raw_mitre:
            mitre = [part.strip() for part in raw_mitre.split(",") if part.strip()]
        evidence = []
        for match in matches:
            strings = match.get("strings", {}) or {}
            selection = ", ".join(
                f"{key}@{','.join(str(offset) for offset, _ in places[:4])}"
                for key, places in sorted(strings.items()))
            evidence.append({
                "kind": "yara",
                "name": str(match.get("rule", "?")),
                "selection": selection or description,
                "evidence": {"strings": strings,
                             "tags": list(match.get("tags", []) or []),
                             "path": str(match.get("path", "") or "")},
            })
        detail = description or f"The binary matched {len(matches)} YARA rule(s)."
        alert = self.alert(
            signal,
            title=(f"YARA match in {where}: {names[0]}"),
            description=(f"{detail} Matched rule(s): {', '.join(names)}."),
            severity=severity,
            score=min(100.0, 60.0 + 8.0 * len(matches)),
            entities={"pid": signal.entities.get("pid"),
                      "process": signal.entities.get("process"),
                      "exe": signal.entities.get("exe"),
                      "yara_rules": names,
                      "yara_paths": paths},
            evidence=evidence,
        )
        if mitre:
            alert.mitre = mitre
        return alert


# --------------------------------------------------------------------------
# network rules
# --------------------------------------------------------------------------
class PortScanRule(Rule):
    """Detects horizontal scanning: one source touching many destination ports."""

    name = "net_port_scan"
    categories = ("network",)
    severity = Severity.HIGH
    stage = Stage.SOURCE
    description = "A source contacted an unusual number of distinct destination ports in a short window."
    recommendation = "Block or rate-limit the source, and verify whether the host was authorised to perform the scan."
    mitre = ("T1046", "Network Service Discovery")

    def reset(self) -> None:
        self._hits: dict[tuple, deque[tuple[float, int, int]]] = defaultdict(deque)
        self._emitted: dict[tuple, float] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "flow_new":
            return None
        src = signal.entities.get("src_ip", "")
        dst = signal.entities.get("dst_ip", "")
        port = signal.entities.get("dst_port", 0)
        if not src or not dst or not port:
            return None
        window = float(self.context.option(self.name, "window", 60.0))
        threshold = int(self.context.option(self.name, "threshold_ports", 12))
        key = (src, dst)
        bucket = self._hits[key]
        bucket.append((signal.ts, port, 0))
        while bucket and signal.ts - bucket[0][0] > window:
            bucket.popleft()
        distinct_ports = {item[1] for item in bucket}
        if len(distinct_ports) < threshold:
            return None
        last = self._emitted.get(key, 0.0)
        if signal.ts - last < window:
            return None
        self._emitted[key] = signal.ts
        evidence = [
            {"ts": ts, "dst_port": p, "note": "connection attempt"}
            for ts, p, _ in list(bucket)[-40:]
        ]
        return self.alert(
            signal,
            title=f"Port scan: {len(distinct_ports)} ports on {dst}",
            description=(
                f"Source {src} opened connections to {len(distinct_ports)} distinct ports "
                f"on {dst} within {window:.0f}s, a signature of network reconnaissance."
            ),
            score=min(100.0, len(distinct_ports) * 2.0),
            entities={"dst_ip": dst, "src_ip": src},
            evidence=evidence,
        )


class VerticalScanRule(Rule):
    """Detects vertical scanning: one source hitting many hosts on one port.

    A normal browser opens connections to many web hosts on port 443, so the
    rule requires the target hosts to be *distinct* and the source to reach
    an unusual count within a short burst, while excluding a plain browser
    pattern (a handful of hosts spread over minutes).
    """

    name = "net_vertical_scan"
    categories = ("network",)
    severity = Severity.HIGH
    stage = Stage.SOURCE
    description = "A source connected to many distinct hosts on the same port in a short burst."
    recommendation = "Check whether the source is a legitimate scanner; otherwise isolate it."
    mitre = ("T1046", "Network Service Discovery")

    def reset(self) -> None:
        self._hits: dict[tuple, deque[tuple[float, str]]] = defaultdict(deque)
        self._emitted: dict[tuple, float] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "flow_new":
            return None
        src = signal.entities.get("src_ip", "")
        dst = signal.entities.get("dst_ip", "")
        port = signal.entities.get("dst_port", 0)
        if not src or not dst or not port:
            return None
        window = float(self.context.option(self.name, "window", 60.0))
        threshold = int(self.context.option(self.name, "threshold_ports", 8))
        key = (src, port)
        bucket = self._hits[key]
        bucket.append((signal.ts, dst))
        while bucket and signal.ts - bucket[0][0] > window:
            bucket.popleft()
        distinct_hosts = {item[1] for item in bucket}
        if len(distinct_hosts) < threshold:
            return None
        # Require a genuine burst: the whole sweep must fit inside the window.
        span = bucket[-1][0] - bucket[0][0] if len(bucket) > 1 else 0.0
        if span > window * 0.8:
            return None
        last = self._emitted.get(key, 0.0)
        if signal.ts - last < window:
            return None
        self._emitted[key] = signal.ts
        evidence = [{"ts": ts, "dst_ip": host} for ts, host in list(bucket)[-40:]]
        return self.alert(
            signal,
            title=f"Vertical scan: {len(distinct_hosts)} hosts on port {port}",
            description=(
                f"Source {src} connected to {len(distinct_hosts)} distinct hosts on port "
                f"{port} within {span:.1f}s."
            ),
            score=min(100.0, len(distinct_hosts) * 2.5),
            entities={"src_ip": src, "dst_port": port},
            evidence=evidence,
        )


class BeaconRule(Rule):
    """Detects C2 beaconing: periodic connections with low jitter."""

    name = "net_beacon"
    categories = ("network",)
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "Connections to the same destination repeat at a near-constant interval."
    recommendation = "Isolate the originating process and capture the traffic for deeper analysis."
    mitre = ("T1071", "Application Layer Protocol")

    def reset(self) -> None:
        self._times: dict[tuple, deque[float]] = defaultdict(deque)
        self._emitted: dict[tuple, float] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "flow_new":
            return None
        src = signal.entities.get("src_ip", "")
        dst = signal.entities.get("dst_ip", "")
        port = signal.entities.get("dst_port", 0)
        if not dst:
            return None
        window = float(self.context.option(self.name, "window", 900.0))
        min_samples = int(self.context.option(self.name, "min_samples", 4))
        jitter_limit = float(self.context.option(self.name, "jitter", 0.25))
        key = (src, dst, port)
        times = self._times[key]
        times.append(signal.ts)
        while times and signal.ts - times[0] > window:
            times.popleft()
        if len(times) < min_samples:
            return None
        ordered = list(times)
        intervals = [b - a for a, b in zip(ordered, ordered[1:], strict=False)]
        if not intervals:
            return None
        mean_interval = statistics.fmean(intervals)
        if mean_interval <= 0:
            return None
        jitter = mean_absolute_deviation(intervals) / mean_interval
        if jitter > jitter_limit:
            return None
        last = self._emitted.get(key, 0.0)
        if signal.ts - last < window:
            return None
        self._emitted[key] = signal.ts
        evidence = [{"ts": t} for t in ordered[-20:]]
        return self.alert(
            signal,
            title=f"Beaconing to {dst}:{port} every ~{mean_interval:.1f}s",
            description=(
                f"{src} contacted {dst}:{port} {len(times)} times with a mean interval of "
                f"{mean_interval:.1f}s and {jitter:.0%} jitter - a classic command-and-control heartbeat."
            ),
            score=min(100.0, 40.0 + len(times) * 5.0),
            entities={"src_ip": src, "dst_ip": dst, "dst_port": port},
            evidence=evidence,
        )


class UnusualPortRule(Rule):
    """Flags connections to ports associated with backdoors and tooling."""

    name = "net_unusual_port"
    categories = ("network",)
    severity = Severity.MEDIUM
    stage = Stage.RESULT
    description = "A connection targeted a port commonly used by backdoors or developer tooling."
    recommendation = "Verify the process owning the socket; terminate it if it is not expected."
    mitre = ("T1571", "Non-Standard Port")

    def reset(self) -> None:
        self._seen: set[tuple] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "flow_new":
            return None
        dst = signal.entities.get("dst_ip", "")
        port = int(signal.entities.get("dst_port", 0) or 0)
        if not port:
            return None
        ports = {int(p) for p in self.context.option(self.name, "ports", [])}
        if port not in ports:
            return None
        key = (signal.entities.get("src_ip", ""), dst, port, signal.ts // 60)
        if key in self._seen:
            return None
        self._seen.add(key)
        return self.alert(
            signal,
            title=f"Connection to unusual port {port} on {dst}",
            description=(
                f"{signal.entities.get('src_ip', '?')} connected to {dst}:{port}, a port often "
                f"associated with backdoors, reverse shells or administrative tooling."
            ),
            score=45.0,
            entities={"dst_ip": dst, "dst_port": port},
            evidence=[{"ts": signal.ts, "raw": signal.raw}],
        )


class ExfilChannelRule(Rule):
    """Detects long-lived, high-volume outbound transfers (data staging)."""

    name = "net_exfil_channel"
    categories = ("network",)
    severity = Severity.HIGH
    stage = Stage.RESULT
    description = "An outbound flow stayed open long enough to move a large volume of data."
    recommendation = "Inspect the flow contents and identify the data set involved."
    mitre = ("T1048", "Exfiltration Over Alternative Protocol")

    def reset(self) -> None:
        self._open: dict[tuple, Signal] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action == "flow_new":
            key = (signal.entities.get("src_ip"), signal.entities.get("dst_ip"),
                   signal.entities.get("dst_port"), signal.entities.get("inode"))
            self._open[key] = signal
            return None
        if signal.action != "flow_closed":
            return None
        key = (signal.entities.get("src_ip"), signal.entities.get("dst_ip"),
               signal.entities.get("dst_port"), signal.entities.get("inode"))
        opened = self._open.pop(key, None)
        if opened is None:
            return None
        dwell = signal.ts - opened.ts
        threshold = float(self.context.option(self.name, "threshold_bytes", 2_000_000))
        # Without packet capture we approximate volume by dwell time and rarity.
        bytes_estimate = dwell * 64_000.0
        if bytes_estimate < threshold or dwell < 30:
            return None
        return self.alert(
            signal,
            title=f"Sustained outbound transfer to {signal.entities.get('dst_ip')}",
            description=(
                f"Flow {signal.entities.get('src_ip')} -> {signal.entities.get('dst_ip')}:"
                f"{signal.entities.get('dst_port')} stayed open for {dwell:.0f}s "
                f"(~{bytes_estimate / 1_000_000:.1f} MB estimated)."
            ),
            score=min(100.0, 30.0 + bytes_estimate / 100_000.0),
            evidence=[{"ts": opened.ts, "note": "opened"}, {"ts": signal.ts, "note": "closed"}],
        )


# --------------------------------------------------------------------------
# DNS rule
# --------------------------------------------------------------------------
class DNSTunnelRule(Rule):
    """Detects DNS tunnelling via long, high-entropy query labels."""

    name = "dns_tunnel"
    categories = ("network",)
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "DNS queries carried unusually long, high-entropy labels - a common covert channel."
    recommendation = "Block the domain and inspect the process generating the queries."
    mitre = ("T1071.004", "DNS")

    def reset(self) -> None:
        self._queries: dict[tuple, deque[tuple[float, str]]] = defaultdict(deque)
        self._emitted: dict[tuple, float] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        query = signal.entities.get("dns_query") or signal.attrs.get("dns_query", "")
        if not query:
            return None
        domain = str(query).strip().rstrip(".").lower()
        if not domain or "." not in domain:
            return None
        labels = domain.split(".")
        longest = max((len(x) for x in labels), default=0)
        min_len = int(self.context.option(self.name, "min_label_len", 40))
        min_entropy = float(self.context.option(self.name, "min_entropy", 3.4))
        entropy = shannon_entropy(domain)
        if longest < min_len and entropy < min_entropy:
            return None
        key = (signal.entities.get("src_ip", ""), signal.entities.get("dst_ip", ""))
        bucket = self._queries[key]
        bucket.append((signal.ts, domain))
        while bucket and signal.ts - bucket[0][0] > 300:
            bucket.popleft()
        if len(bucket) < 3:
            return None
        last = self._emitted.get(key, 0.0)
        if signal.ts - last < 300:
            return None
        self._emitted[key] = signal.ts
        evidence = [{"ts": ts, "query": d[:200]} for ts, d in list(bucket)[-20:]]
        return self.alert(
            signal,
            title=f"DNS tunnelling suspected via {domain[-40:]}",
            description=(
                f"{len(bucket)} DNS queries with long/high-entropy labels observed "
                f"(longest label {longest} chars, entropy {entropy:.2f})."
            ),
            score=min(100.0, 40.0 + longest),
            entities={"domain": domain},
            evidence=evidence,
        )


# --------------------------------------------------------------------------
# authentication rules
# --------------------------------------------------------------------------
class AuthBruteForceRule(Rule):
    """Detects repeated authentication failures from one source."""

    name = "auth_brute_force"
    categories = ("log",)
    severity = Severity.HIGH
    stage = Stage.SOURCE
    description = "Multiple authentication failures originated from the same source address."
    recommendation = "Block the source, rotate affected credentials and audit successful logins from it."
    mitre = ("T1110", "Brute Force")

    def reset(self) -> None:
        self._fails: dict[tuple, deque[tuple[float, str]]] = defaultdict(deque)
        self._emitted: dict[tuple, float] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action not in {"auth_fail", "sudo_fail"}:
            return None
        src = signal.entities.get("src_ip", "")
        user = signal.entities.get("user", "")
        key = (src, user)
        window = float(self.context.option(self.name, "window", 300.0))
        threshold = int(self.context.option(self.name, "threshold", 5))
        bucket = self._fails[key]
        bucket.append((signal.ts, user))
        while bucket and signal.ts - bucket[0][0] > window:
            bucket.popleft()
        if len(bucket) < threshold:
            return None
        last = self._emitted.get(key, 0.0)
        if signal.ts - last < window:
            return None
        self._emitted[key] = signal.ts
        evidence = [{"ts": ts, "user": u, "raw": signal.raw[:200]} for ts, u in list(bucket)[-30:]]
        return self.alert(
            signal,
            title=f"Authentication brute force from {src or 'unknown'}",
            description=(
                f"{len(bucket)} failed authentication attempts for user '{user or 'unknown'}' "
                f"from {src or 'an unidentified source'} within {window:.0f}s."
            ),
            score=min(100.0, len(bucket) * 6.0),
            entities={"src_ip": src, "user": user},
            evidence=evidence,
        )


class AuthSuccessAnomalyRule(Rule):
    """Flags a successful login that follows failures, or lands on a privileged account."""

    name = "auth_success_anomaly"
    categories = ("log",)
    severity = Severity.HIGH
    stage = Stage.RESULT
    description = "A successful authentication followed repeated failures, or targeted a privileged account."
    recommendation = "Validate the login with the account owner and review the session's commands."
    mitre = ("T1078", "Valid Accounts")

    PRIVILEGED: ClassVar[set[str]] = {"root", "admin", "administrator", "sudo", "wheel", "operator"}

    def reset(self) -> None:
        self._fails: dict[tuple, int] = defaultdict(int)
        self._emitted: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        src = signal.entities.get("src_ip", "")
        user = str(signal.entities.get("user", "") or "")
        key = (src, user)
        if signal.action in {"auth_fail", "sudo_fail"}:
            self._fails[key] += 1
            return None
        if signal.action not in {"auth_success", "session_open"}:
            return None
        failures = self._fails.get(key, 0)
        privileged = user.lower() in self.PRIVILEGED
        if failures < 3 and not privileged:
            return None
        dedupe = f"{src}:{user}:{signal.ts // 300}"
        if dedupe in self._emitted:
            return None
        self._emitted.add(dedupe)
        reason = []
        if failures >= 3:
            reason.append(f"{failures} prior failed attempts")
        if privileged:
            reason.append(f"privileged account '{user}'")
        return self.alert(
            signal,
            title=f"Suspicious successful authentication for '{user or 'unknown'}'",
            description=(
                f"Successful login for {user or 'unknown'} from {src or 'unknown'} "
                f"({', '.join(reason)})."
            ),
            score=min(100.0, 40.0 + failures * 5.0 + (20 if privileged else 0)),
            entities={"src_ip": src, "user": user},
            evidence=[{"ts": signal.ts, "raw": signal.raw[:300]}],
        )


class SuspiciousCommandRule(Rule):
    """Flags log lines that show classic post-exploitation tooling."""

    name = "log_suspicious_command"
    categories = ("log",)
    severity = Severity.MEDIUM
    stage = Stage.PATH
    description = "A log line contained a command commonly used for download-and-execute or persistence."
    recommendation = "Review the process tree around this event and block the technique."
    mitre = ("T1059", "Command and Scripting Interpreter")

    def reset(self) -> None:
        self._seen: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "suspicious_command":
            return None
        fingerprint = signal.raw[:120]
        if fingerprint in self._seen:
            return None
        self._seen.add(fingerprint)
        return self.alert(
            signal,
            title="Suspicious command pattern in logs",
            description="A log entry matched a download-and-execute or persistence pattern.",
            score=40.0,
            entities={"pid": signal.entities.get("pid")},
            evidence=[{"ts": signal.ts, "raw": signal.raw[:300]}],
        )


class ExecCommandAnomalyRule(Rule):
    """Flags dangerous command patterns observed at process execution."""

    name = "exec_command_anomaly"
    categories = ("process",)
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "A process was executed with a command line matching a known dangerous pattern."
    recommendation = "Terminate the process, capture the binary and review how it was launched."
    mitre = ("T1059", "Command and Scripting Interpreter")

    PATTERNS: tuple[tuple[str, str, Severity, float], ...] = (
        ("download_and_execute", r"(?:curl|wget|fetch)[^\n|;]*[|;]\s*(?:/bin/|/usr/bin/)?(?:ba|z|da)?sh\b",
         Severity.CRITICAL, 90.0),
        ("reverse_shell", r"/dev/(?:tcp|udp)/|bash\s+-i\s*>&|\bnc\b[^\n]*-e\s*/bin/(?:ba)?sh",
         Severity.CRITICAL, 95.0),
        ("encoded_exec", r"base64\s+(?:-d|--decode)[^\n|]*[|;]",
         Severity.HIGH, 75.0),
        ("credential_access", r"(?:cat|less|more|strings|tail|head)\s+[^\n]*(?:/etc/shadow|"
                              r"\.ssh/id_[a-z]+|/etc/passwd|credentials|\.aws/credentials)",
         Severity.HIGH, 70.0),
        ("persistence", r"(?:>>?\s*/etc/cron|/var/spool/cron|systemctl\s+enable|"
                        r">>?\s*/etc/rc\.local|(?<![A-Za-z0-9_])\.(?:bashrc|profile)\b)",
         Severity.HIGH, 72.0),
        ("history_tampering", r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|"
                              r"export\s+HISTSIZE=0",
         Severity.MEDIUM, 45.0),
        ("shell_spawn", r"(?:/bin/|/usr/bin/)?(?:ba|z|k)?sh\s+-c\b[^\n]*(?:curl|wget|nc\s|"
                        r"python\s+-c|perl\s+-e)",
         Severity.HIGH, 80.0),
        ("disable_security", r"(?:systemctl\s+(?:stop|disable)[^\n]*(?:firewalld|auditd|falco)|"
                             r"setenforce\s+0|iptables\s+-F)",
         Severity.CRITICAL, 88.0),
    )

    def reset(self) -> None:
        self._seen: set[str] = set()
        self._compiled = tuple(
            (name, re.compile(pattern, re.I), severity, score)
            for name, pattern, severity, score in self.PATTERNS
        )

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action not in {"process_exec", "process_start"}:
            return None
        cmdline = str(signal.entities.get("cmdline", ""))
        if not cmdline:
            return None
        for name, pattern, severity, score in self._compiled:
            if not pattern.search(cmdline):
                continue
            fingerprint = f"{signal.entities.get('pid')}:{name}:{cmdline[:80]}"
            if fingerprint in self._seen:
                return None
            self._seen.add(fingerprint)
            return self.alert(
                signal,
                title=f"Dangerous execution pattern: {name.replace('_', ' ')}",
                description=(
                    f"Process {signal.entities.get('process')}"
                    f"({signal.entities.get('pid')}) was launched with a command line matching "
                    f"the '{name}' pattern: {cmdline[:200]}"
                ),
                severity=severity,
                score=score,
                entities={"pid": signal.entities.get("pid"),
                          "process": signal.entities.get("process"),
                          "pattern": name},
                evidence=[{"ts": signal.ts, "cmdline": cmdline[:500],
                           "pattern": name, "ppid": signal.entities.get("ppid")}],
            )
        return None


class SuspiciousChainRule(Rule):
    """Flags malicious *process chains* detected by the lineage watcher."""

    name = "process_chain_anomaly"
    categories = ("process",)
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "A process chain matched a known malicious execution pattern."
    recommendation = "Terminate the process tree, preserve the host and review the chain's origin."
    mitre = ("T1059.004", "Unix Shell")

    PATTERN_SEVERITY: ClassVar[dict[str, Severity]] = {
        "download_and_execute": Severity.CRITICAL,
        "encoded_download_and_execute": Severity.CRITICAL,
        "reverse_shell": Severity.CRITICAL,
        "interpreter_spawns_network_tool": Severity.HIGH,
        "persistence_write": Severity.HIGH,
        "privilege_escalation": Severity.HIGH,
    }

    def reset(self) -> None:
        self._seen: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "suspicious_chain":
            return None
        pattern = str(signal.entities.get("pattern", ""))
        fingerprint = f"{signal.entities.get('pid')}:{pattern}"
        if fingerprint in self._seen:
            return None
        self._seen.add(fingerprint)
        reasons = signal.attrs.get("reasons", []) or []
        chain = signal.entities.get("chain", "")
        severity = self.PATTERN_SEVERITY.get(pattern, self.severity)
        score = {"reverse_shell": 95.0, "download_and_execute": 90.0,
                 "encoded_download_and_execute": 85.0}.get(pattern, 65.0)
        return self.alert(
            signal,
            title=f"Malicious process chain: {pattern.replace('_', ' ')}",
            description=(
                f"Chain {chain}. " + "; ".join(str(r) for r in reasons)
            ),
            severity=severity,
            score=score,
            entities={"pid": signal.entities.get("pid"),
                      "process": signal.entities.get("process"),
                      "chain": chain, "pattern": pattern},
            evidence=[{"ts": signal.ts, "chain": chain,
                       "cmdline": signal.entities.get("cmdline", ""),
                       "reasons": reasons}],
        )


# --------------------------------------------------------------------------
# ARP rules
# --------------------------------------------------------------------------
class ARPScanRule(Rule):
    """Detects ARP sweeps: one host asking for many addresses.

    An ARP request is the cheapest way to map a network - it needs no
    privileges, no DNS and no answer. A burst of requests for many
    different targets is therefore a reliable sign of reconnaissance.
    """

    name = "net_arp_scan"
    categories = ("network",)
    severity = Severity.MEDIUM
    stage = Stage.SOURCE
    description = "A host sent many ARP requests for different addresses - a network sweep."
    recommendation = "Identify the process that sent the sweep and check whether it is authorised."
    mitre = ("T1018", "Remote System Discovery")

    def reset(self) -> None:
        self._requests: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._emitted: dict[str, float] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "arp_request":
            return None
        source = str(signal.entities.get("src_ip", ""))
        target = str(signal.entities.get("dst_ip", "") or
                     signal.entities.get("target_ip", ""))
        if not source:
            return None
        threshold = int(self.context.option(self.name, "threshold_targets", 20))
        window = float(self.context.option(self.name, "window", 60.0))
        bucket = self._requests[source]
        bucket.append((signal.ts, target))
        while bucket and signal.ts - bucket[0][0] > window:
            bucket.popleft()
        distinct = {item[1] for item in bucket}
        if len(distinct) < threshold:
            return None
        last = self._emitted.get(source, 0.0)
        if signal.ts - last < window:
            return None
        self._emitted[source] = signal.ts
        return self.alert(
            signal,
            title=f"ARP sweep from {source}",
            description=(f"{source} asked for {len(distinct)} different "
                         f"addresses in {window:.0f} seconds."),
            score=min(100.0, 30.0 + len(distinct)),
            entities={"src_ip": source, "targets": len(distinct)},
            evidence=[{"kind": "arp", "name": "target",
                       "selection": f"{target} requested by {source}"}],
        )


class ARPSpoofRule(Rule):
    """Detects ARP answers for addresses the sender does not own.

    An ARP reply claims "this address is mine". When the claimed
    address does not belong to the sender's own segment - or when the
    same address is claimed by several different hardware addresses -
    the traffic is being redirected.
    """

    name = "net_arp_spoof"
    categories = ("network",)
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "An ARP reply claimed an address that does not belong to the sender."
    recommendation = "Check the host for a static ARP entry, a rogue DHCP server or a spoofing tool."
    mitre = ("T1557.002", "ARP Cache Poisoning")

    def reset(self) -> None:
        self._claims: dict[str, dict[str, float]] = {}
        self._reported: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.action != "arp_reply":
            return None
        claimed = str(signal.entities.get("src_ip", ""))
        sender = str(signal.entities.get("src_mac", ""))
        target = str(signal.entities.get("dst_ip", "") or
                     signal.entities.get("target_ip", ""))
        if not claimed or not sender:
            return None
        # The sender claims the address in the sender protocol field and
        # asks for the target address: when they differ, the reply is
        # answering for somebody else.
        if target and target != claimed:
            key = f"{claimed}:{sender}"
            if key in self._reported:
                return None
            self._reported.add(key)
            return self.alert(
                signal,
                title=f"ARP reply claims {claimed} from {sender}",
                description=(f"The hardware address {sender} answered for {claimed} "
                             f"while the request was for {target}."),
                score=90.0,
                entities={"src_ip": claimed, "src_mac": sender,
                          "target_ip": target},
                evidence=[{"kind": "arp", "name": "claim",
                           "selection": f"{sender} claims {claimed}"}],
            )
        # The same address claimed by two different hardware addresses.
        previous = self._claims.get(claimed)
        if previous is not None and previous["mac"] != sender:
            key = f"{claimed}:{sender}:{previous['mac']}"
            if key in self._reported:
                return None
            self._reported.add(key)
            return self.alert(
                signal,
                title=f"Conflicting ARP claims for {claimed}",
                description=(f"The address {claimed} was claimed by {previous['mac']} "
                             f"and by {sender}."),
                score=95.0,
                entities={"src_ip": claimed, "src_mac": sender},
                evidence=[{"kind": "arp", "name": "conflict",
                           "selection": f"{previous['mac']} vs {sender}"}],
            )
        self._claims[claimed] = {"mac": sender, "ts": signal.ts}
        return None


# --------------------------------------------------------------------------
# registry
# --------------------------------------------------------------------------
RULE_CLASSES: tuple[type[Rule], ...] = (
    PortScanRule,
    VerticalScanRule,
    BeaconRule,
    UnusualPortRule,
    ExfilChannelRule,
    DNSTunnelRule,
    ARPScanRule,
    ARPSpoofRule,
    AuthBruteForceRule,
    AuthSuccessAnomalyRule,
    SuspiciousCommandRule,
    SuspiciousChainRule,
    ExecCommandAnomalyRule,
    ProcessInjectionRule,
    ProcessArtifactRule,
    YaraMatchRule,
)


def build_rules(context: RuleContext) -> list[Rule]:
    """Instantiate the enabled rule set."""
    rules: list[Rule] = []
    for rule_cls in RULE_CLASSES:
        if not context.enabled(rule_cls.name):
            continue
        rules.append(rule_cls(context))
    return rules


def rule_catalogue() -> list[dict[str, Any]]:
    """Static description of every rule, for `aetherpulse rules`."""
    from .payload_rules import (
        CleartextExfilRule,
        DNSQueryAnomalyRule,
        DNSSRebindingRule,
        DNSTXTExfilRule,
        DoHDetectionRule,
        ProtocolAnomalyRule,
        VolumeOutlierRule,
    )

    catalogue = []
    for rule_cls in (*RULE_CLASSES, DNSTXTExfilRule, DNSQueryAnomalyRule,
                     CleartextExfilRule, DoHDetectionRule, ProtocolAnomalyRule,
                     DNSSRebindingRule, VolumeOutlierRule):
        catalogue.append({
            "name": rule_cls.name,
            "severity": rule_cls.severity.value,
            "stage": rule_cls.stage.value,
            "description": rule_cls.description,
            "mitre": list(rule_cls.mitre),
            "tier": "payload" if rule_cls not in RULE_CLASSES else "metadata",
        })
    return catalogue
