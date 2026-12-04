"""Process lineage analysis.

A single suspicious process is far less interesting than the *chain* that
produced it. ``sh -c 'curl ... | sh'`` is only interesting when you can
see that a shell spawned a downloader which spawned another shell.

This module reconstructs parent/child relationships from the shared
process scanner and scores the chains it finds against known malicious
patterns.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ..core.models import Severity, Signal, Stage, now
from .procscan import ProcRecord, ProcScanner

# Processes that are normal parents of network tools.
NETWORK_TOOLS = {
    "curl", "wget", "nc", "ncat", "netcat", "socat", "http", "httpie",
    "ssh", "scp", "sftp", "ftp", "rsync", "telnet", "openssl", "python",
    "python3", "perl", "ruby", "php", "node", "nc.openbsd", "busybox",
}

# Interpreters that should rarely spawn network tools directly.
INTERPRETERS = {
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish",
    "python", "python3", "perl", "ruby", "php", "node", "lua",
}

PIPE_EXEC_RE = re.compile(
    r"(?:\||;|&&|\$\()\s*(?:/bin/|/usr/bin/)?(?:ba|z|k|da)?sh\b", re.I)
DOWNLOAD_RE = re.compile(
    r"\b(?:curl|wget|fetch)\b.*?(?:\||;|&&)\s*(?:/bin/|/usr/bin/)?"
    r"(?:ba|z|k|da)?sh\b", re.I)
BASE64_EXEC_RE = re.compile(r"\bbase64\b.*?\|\s*(?:ba)?sh\b", re.I)
REVERSE_SHELL_RE = re.compile(
    r"/dev/(?:tcp|udp)/|bash\s+-i\s*>&|\bnc\b.*?-e\s*/bin/(?:ba)?sh", re.I)
SUDO_RE = re.compile(r"^sudo\b|\bsu\b\s+\-|\bdoas\b", re.I)
CRON_WRITE_RE = re.compile(
    r"(?:>>?\s*/etc/cron|/var/spool/cron|\bsystemctl\s+enable\b|"
    r">>?\s*/etc/rc\.local|\.bashrc|\.profile|/etc/systemd/system)", re.I)


def chain_description(chain: Iterable[ProcRecord]) -> str:
    """Render a process chain as ``a > b > c``."""
    return " > ".join(f"{p.comm}({p.pid})" for p in chain)


@dataclass(slots=True)
class LineageVerdict:
    """The outcome of scoring one process chain."""

    suspicious: bool = False
    severity: Severity = Severity.INFO
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    pattern: str = ""


def score_chain(chain: list[ProcRecord]) -> LineageVerdict:
    """Score a process chain against known malicious shapes."""
    verdict = LineageVerdict()
    if not chain:
        return verdict
    full_cmd = " ".join(p.cmdline for p in chain)
    comms = [p.comm.lower() for p in chain]

    # 1. Download piped straight into a shell.
    if DOWNLOAD_RE.search(full_cmd):
        verdict.suspicious = True
        verdict.severity = Severity.CRITICAL
        verdict.score = 90.0
        verdict.pattern = "download_and_execute"
        verdict.reasons.append("a downloader piped its output into a shell interpreter")
        return verdict

    # 2. base64 decode piped into a shell.
    if BASE64_EXEC_RE.search(full_cmd):
        verdict.suspicious = True
        verdict.severity = Severity.CRITICAL
        verdict.score = 85.0
        verdict.pattern = "encoded_download_and_execute"
        verdict.reasons.append("base64-encoded content was piped into a shell")
        return verdict

    # 3. Reverse shell primitives.
    if REVERSE_SHELL_RE.search(full_cmd):
        verdict.suspicious = True
        verdict.severity = Severity.CRITICAL
        verdict.score = 95.0
        verdict.pattern = "reverse_shell"
        verdict.reasons.append("the command line contains a reverse-shell primitive")
        return verdict

    # 4. An interpreter directly spawning a network tool.
    if len(chain) >= 2:
        parent_comm = comms[-2]
        child_comm = comms[-1]
        if parent_comm in INTERPRETERS and child_comm in NETWORK_TOOLS:
            verdict.suspicious = True
            verdict.severity = Severity.HIGH
            verdict.score = 65.0
            verdict.pattern = "interpreter_spawns_network_tool"
            verdict.reasons.append(
                f"the interpreter {parent_comm} spawned the network tool {child_comm}")

    # 5. Persistence mechanism.
    if CRON_WRITE_RE.search(full_cmd):
        verdict.suspicious = True
        verdict.severity = Severity.HIGH
        verdict.score = max(verdict.score, 70.0)
        verdict.pattern = verdict.pattern or "persistence_write"
        verdict.reasons.append("the command targeted a persistence location")

    # 6. Privilege escalation attempts.
    if SUDO_RE.search(chain[0].cmdline or "") and len(chain) >= 2:
        verdict.suspicious = True
        verdict.severity = Severity.HIGH
        verdict.score = max(verdict.score, 60.0)
        verdict.pattern = verdict.pattern or "privilege_escalation"
        verdict.reasons.append("a privileged command spawned a child process")

    return verdict


class LineageWatcher:
    """Tracks process chains and reports suspicious ones."""

    name = "lineage"

    def __init__(self, host: str = "localhost", scanner: ProcScanner | None = None,
                 proc_root: Path = Path("/proc"),
                 *, max_history: int = 512,
                 identity_provider=None) -> None:
        """identity_provider: optional callable(pid) -> dict with
        start_time_ns / cgroup_id / ppid coming from the eBPF plane.
        When present it is preferred over the /proc sampling data for
        stable process identity (defeats PID reuse).
        """
        self.host = host
        self.proc_root = proc_root
        self._owns_scanner = scanner is None
        self.scanner = scanner or ProcScanner(proc_root)
        self.max_history = max_history
        self.identity_provider = identity_provider
        self._reported: set[str] = set()
        self._scored: set[int] = set()
        self._cursor = 0

    def poll(self) -> list[Signal]:
        """Score the chains of every process that appeared since last time."""
        # Idempotent within a cycle, so calling it twice is harmless.
        self.scanner.refresh()
        # Read the events with a cursor, so the execution watcher still
        # sees the same set of processes.
        born, _died, recycled, exec_changed, cursor = self.scanner.events(after=self._cursor)
        self._cursor = cursor
        signals: list[Signal] = []

        targets = set(born) | set(recycled) | set(exec_changed)
        for pid in sorted(targets):
            record = self.scanner.records.get(pid)
            if record is None:
                continue
            chain = self.scanner.ancestry(pid)
            if not chain:
                continue
            verdict = score_chain(chain)
            if not verdict.suspicious:
                continue
            # Prefer the high-fidelity identity from eBPF when available
            start = getattr(chain[0], "starttime", 0)
            if self.identity_provider is not None:
                try:
                    ident = self.identity_provider(chain[0].pid)
                    if ident and ident.get("start_time_ns"):
                        start = ident["start_time_ns"]
                except Exception:
                    pass
            fingerprint = f"{chain[0].pid}:{start}:{verdict.pattern}"
            if fingerprint in self._reported:
                continue
            self._reported.add(fingerprint)
            signals.append(Signal(
                ts=now(), collector=self.name, host=self.host,
                category="process", action="suspicious_chain",
                stage_hint=Stage.PATH,
                severity_hint=verdict.severity,
                entities={
                    "pid": record.pid, "process": record.comm,
                    "ppid": record.ppid, "uid": record.uid,
                    "cmdline": record.cmdline[:256],
                    "chain": chain_description(chain),
                    "pattern": verdict.pattern,
                },
                attrs={"reasons": verdict.reasons},
                raw=chain_description(chain) + " :: " + record.cmdline[:200],
            ))

        if len(self._scored) > self.max_history:
            self._scored.clear()
        return signals

    def cmdline_cache(self) -> dict[int, str]:
        """The cached command lines, for sharing with other collectors."""
        return self.scanner.cmdline_cache()

    @property
    def cursor(self) -> int:
        """The sequence number of the last event this watcher consumed."""
        return self._cursor
