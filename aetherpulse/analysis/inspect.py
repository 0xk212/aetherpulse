"""Escalated forensic inspection of a single process.

The metadata tier sees *what* a process is: its name, its command line,
its parent. That is enough for most of the work, but it is not enough
to tell a strange command line from an actual intrusion. When a rule
flags a process, the engine escalates and looks **inside** it:

* the executable it really runs (``/proc/<pid>/exe``);
* its memory maps (``/proc/<pid>/maps``) - a private writable and
  executable mapping, an anonymous executable mapping or a mapping of a
  file that no longer exists are all signs of injected code;
* its open file descriptors - ``memfd:`` files, another process'
  memory and deleted files are the tools of an injector;
* its environment - ``LD_PRELOAD`` hijacks every library call of the
  process;
* whether something is already attached to it (``TracerPid``).

The inspection is **triggered, never scheduled**. Reading the maps of
every process would cost more than the whole engine, so it only
happens for the handful of processes a rule already flagged, and the
engine remembers what it has already looked at.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Severity, Signal, Stage, now

#: The directories an attacker uses to stage a payload. A *running*
#: program that has a mapping or an open file in one of them is worth
#: a look, whatever the program itself is.
STAGING_DIRECTORIES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")

#: The prefixes of an anonymous file: ``memfd:`` is a file that only
#: exists in memory, and it is how a payload is handed to a process
#: without ever touching the disk.
ANONYMOUS_FILE_PREFIXES = ("memfd:", "/memfd:")

#: The environment variables that change how the loader behaves.
#: Their presence in a process that is not supposed to use them is a
#: strong sign of a hijack.
DANGEROUS_ENVIRONMENT = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH",
                         "LD_AUDIT_PATH")

#: The kernel provided pseudo mappings. ``[vdso]`` is the virtual
#: dynamic shared object, ``[vvar]`` the kernel variables and
#: ``[vsyscall]`` the legacy system call page. They are executable and
#: they have no file behind them, but they are part of every process
#: on the machine - they are not injected code.
KERNEL_MAPPINGS = ("[vdso]", "[vvar]", "[vsyscall]", "[vectors]")

#: The fields of ``/proc/<pid>/status`` that are worth keeping.
_STATUS_FIELDS = ("Name", "State", "Pid", "PPid", "Uid", "Gid", "TracerPid",
                  "Seccomp", "CapEff", "Threads", "VmRSS", "VmSize")


@dataclass(slots=True)
class Finding:
    """One thing the inspection found."""

    name: str
    severity: Severity
    detail: str
    category: str = "anomaly"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "severity": self.severity.value,
            "detail": self.detail,
            "category": self.category,
            "evidence": dict(self.evidence),
        }


@dataclass(slots=True)
class Inspection:
    """The forensic report of one process."""

    pid: int
    ts: float = 0.0
    host: str = "localhost"
    ok: bool = True
    error: str = ""
    process: str = ""
    exe: str = ""
    exe_deleted: bool = False
    cmdline: str = ""
    uid: int = -1
    state: str = ""
    tracer_pid: int = 0
    cgroup: str = ""
    maps: int = 0
    fds: int = 0
    deleted_fds: int = 0
    rss_kb: int = 0
    status: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    #: The mappings that were worth a look, for the report.
    suspicious_maps: list[str] = field(default_factory=list)
    suspicious_fds: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        """The severity of the report, as a number."""
        worst = 0.0
        for finding in self.findings:
            worst = max(worst, _SEVERITY_SCORE.get(finding.severity, 20.0))
        return worst

    @property
    def injected(self) -> bool:
        """Whether the findings point at injected code."""
        return any(finding.category == "injection" for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "ts": self.ts,
            "host": self.host,
            "ok": self.ok,
            "error": self.error,
            "process": self.process,
            "exe": self.exe,
            "exe_deleted": self.exe_deleted,
            "cmdline": self.cmdline,
            "uid": self.uid,
            "state": self.state,
            "tracer_pid": self.tracer_pid,
            "cgroup": self.cgroup,
            "maps": self.maps,
            "fds": self.fds,
            "deleted_fds": self.deleted_fds,
            "rss_kb": self.rss_kb,
            "status": dict(self.status),
            "findings": [finding.to_dict() for finding in self.findings],
            "suspicious_maps": list(self.suspicious_maps),
            "suspicious_fds": list(self.suspicious_fds),
            "score": round(self.score, 1),
        }

    def to_signal(self) -> Signal:
        """The inspection as a signal, so the rules can see it."""
        names = [finding.name for finding in self.findings]
        categories = sorted({finding.category for finding in self.findings})
        entities: dict[str, Any] = {
            "pid": self.pid,
            "process": self.process,
            "exe": self.exe,
            "cmdline": self.cmdline[:256],
            "uid": self.uid,
            "tracer_pid": self.tracer_pid,
            "cgroup": self.cgroup,
        }
        attrs: dict[str, Any] = {
            "findings": [finding.to_dict() for finding in self.findings],
            "finding_names": names,
            "finding_categories": categories,
            "injected": self.injected,
            "score": self.score,
            "maps": self.maps,
            "fds": self.fds,
            "exe_deleted": self.exe_deleted,
            "suspicious_maps": self.suspicious_maps[:20],
            "suspicious_fds": self.suspicious_fds[:20],
        }
        severity = Severity.INFO
        for finding in self.findings:
            if _SEVERITY_ORDER.get(finding.severity, 0) > _SEVERITY_ORDER.get(severity, 0):
                severity = finding.severity
        raw = (f"inspection of pid {self.pid} ({self.process}): "
               f"{len(self.findings)} finding(s)")
        if self.findings:
            raw += " - " + "; ".join(f"{finding.name}: {finding.detail}"
                                     for finding in self.findings)
        return Signal(
            ts=self.ts or now(),
            collector="inspector",
            host=self.host,
            category="memory",
            action="process_inspected",
            stage_hint=Stage.PATH,
            severity_hint=severity,
            entities=entities,
            attrs=attrs,
            raw=raw,
        )


_SEVERITY_SCORE = {
    Severity.INFO: 5.0,
    Severity.LOW: 15.0,
    Severity.MEDIUM: 40.0,
    Severity.HIGH: 70.0,
    Severity.CRITICAL: 95.0,
}

_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

#: A line of ``/proc/<pid>/maps``:
#: ``address perms offset dev inode pathname``
_MAPS_RE = re.compile(
    r"^(?P<start>[0-9a-f]+)-(?P<end>[0-9a-f]+)\s+"
    r"(?P<perms>[rwxsp-]{4})\s+"
    r"(?P<offset>[0-9a-f]+)\s+"
    r"(?P<dev>\S+)\s+"
    r"(?P<inode>\d+)\s*"
    r"(?P<path>.*)$"
)


class DeepInspector:
    """Inspects one process at a time, on demand."""

    def __init__(self, proc_root: Path = Path("/proc")) -> None:
        self.proc_root = Path(proc_root)
        #: The processes that were already inspected, with the moment.
        self._seen: dict[int, float] = {}

    # -- the public entry point ---------------------------------------------
    def inspect(self, pid: int, *, host: str = "localhost") -> Inspection:
        """Look inside one process and report what is wrong with it."""
        report = Inspection(pid=pid, ts=now(), host=host)
        base = f"{self.proc_root}/{pid}"
        if not os.path.isdir(base):
            report.ok = False
            report.error = "the process does not exist (any more)"
            return report
        try:
            self._read_identity(report, base)
            self._read_status(report, base)
            self._read_cgroup(report, base)
            self._read_maps(report, base)
            self._read_fds(report, base)
            self._read_environment(report, base)
        except OSError as exc:
            report.ok = False
            report.error = str(exc)
        return report

    def should_inspect(self, pid: int, *, cooldown: float = 300.0,
                       moment: float | None = None) -> bool:
        """Whether this process is worth another look."""
        stamp = moment if moment is not None else now()
        last = self._seen.get(pid)
        if last is not None and stamp - last < cooldown:
            return False
        self._seen[pid] = stamp
        return True

    def forget(self, pid: int) -> None:
        self._seen.pop(pid, None)

    # -- the pieces ---------------------------------------------------------
    def _read_identity(self, report: Inspection, base: str) -> None:
        try:
            target = os.readlink(f"{base}/exe")
        except OSError:
            target = ""
        if target.endswith(" (deleted)"):
            report.exe_deleted = True
            target = target[: -len(" (deleted)")]
        report.exe = target
        if report.exe_deleted:
            # The binary is gone from the disk but the process still
            # runs it. That is either an upgrade that did not restart
            # the service, or an attacker who does not want the file to
            # be found.
            report.findings.append(Finding(
                name="deleted_executable",
                severity=Severity.HIGH,
                category="tampering",
                detail=("the executable was deleted from the disk while the "
                        "process is still running it"),
                evidence={"exe": report.exe},
            ))
        try:
            with open(f"{base}/cmdline", "rb") as handle:
                raw = handle.read(4096)
            report.cmdline = raw.replace(b"\x00", b" ").strip().decode(
                errors="replace")[:1024]
        except OSError:
            report.cmdline = ""
        report.process = report.cmdline.split(" ", 1)[0] if report.cmdline else ""

    def _read_status(self, report: Inspection, base: str) -> None:
        try:
            with open(f"{base}/status", errors="replace") as handle:
                text = handle.read()
        except OSError:
            return
        for line in text.splitlines():
            name, _, value = line.partition(":")
            if name not in _STATUS_FIELDS:
                continue
            value = value.strip()
            report.status[name] = value
        report.state = report.status.get("State", "").split()[0] if report.status.get("State") else ""
        report.process = report.status.get("Name", report.process)
        try:
            report.tracer_pid = int(report.status.get("TracerPid", "0") or 0)
        except ValueError:
            report.tracer_pid = 0
        uid = report.status.get("Uid", "")
        first = uid.split()[0] if uid else ""
        try:
            report.uid = int(first)
        except ValueError:
            report.uid = -1
        rss = report.status.get("VmRSS", "")
        if rss:
            try:
                report.rss_kb = int(rss.split()[0])
            except (ValueError, IndexError):
                report.rss_kb = 0
        if report.tracer_pid:
            report.findings.append(Finding(
                name="being_traced",
                severity=Severity.MEDIUM,
                category="anomaly",
                detail=(f"pid {report.tracer_pid} is attached to the process - "
                        "it is being debugged or injected into"),
                evidence={"tracer_pid": report.tracer_pid},
            ))

    def _read_cgroup(self, report: Inspection, base: str) -> None:
        try:
            with open(f"{base}/cgroup", errors="replace") as handle:
                text = handle.read()
        except OSError:
            return
        for line in text.splitlines():
            _, _, path = line.partition(":")
            path = path.strip()
            if path:
                report.cgroup = path
                break

    def _read_maps(self, report: Inspection, base: str) -> None:
        try:
            with open(f"{base}/maps", errors="replace") as handle:
                text = handle.read()
        except OSError:
            return
        anonymous_executable = 0
        writable_executable = 0
        for line in text.splitlines():
            report.maps += 1
            match = _MAPS_RE.match(line)
            if not match:
                continue
            perms = match.group("perms")
            path = match.group("path").strip()
            executable = "x" in perms
            writable = "w" in perms
            # The fourth character of the permissions is the sharing
            # flag: "p" for private, "s" for shared, "-" for neither.
            private = perms.endswith("p")
            if executable and writable:
                writable_executable += 1
                report.suspicious_maps.append(line.strip())
                kind = "private" if private else "shared"
                report.findings.append(Finding(
                    name="writable_executable_mapping",
                    severity=Severity.CRITICAL,
                    category="injection",
                    detail=(f"a {kind} mapping is writable and executable at "
                            "the same time - the shape of injected code"),
                    evidence={"mapping": line.strip(), "private": private},
                ))
                continue
            if not path:
                # A real anonymous mapping: no name and no file.
                if executable:
                    anonymous_executable += 1
                    report.suspicious_maps.append(line.strip())
                continue
            if path in KERNEL_MAPPINGS:
                # A page the kernel itself provides.
                continue
            if path.startswith("["):
                # A named pseudo mapping ([heap], [stack], ...). None of
                # them is executable in a healthy process.
                if executable:
                    anonymous_executable += 1
                    report.suspicious_maps.append(line.strip())
                continue
            if path.startswith(ANONYMOUS_FILE_PREFIXES):
                report.suspicious_maps.append(line.strip())
                report.findings.append(Finding(
                    name="anonymous_file_mapping",
                    severity=Severity.CRITICAL,
                    category="injection",
                    detail=("the process mapped an anonymous memory file - "
                            "a payload that never touched the disk"),
                    evidence={"mapping": line.strip()},
                ))
                continue
            if path.endswith(" (deleted)") and executable:
                report.suspicious_maps.append(line.strip())
                report.findings.append(Finding(
                    name="deleted_executable_mapping",
                    severity=Severity.HIGH,
                    category="injection",
                    detail=("the process still runs a file that has been "
                            "deleted from the disk"),
                    evidence={"mapping": line.strip()},
                ))
                continue
            if path.startswith(STAGING_DIRECTORIES) and executable:
                report.suspicious_maps.append(line.strip())
                report.findings.append(Finding(
                    name="staging_directory_mapping",
                    severity=Severity.HIGH,
                    category="staging",
                    detail=(f"an executable is mapped from {path.split('/')[1] or '/'} "
                            "- a temporary directory"),
                    evidence={"mapping": line.strip()},
                ))
        if anonymous_executable:
            report.findings.append(Finding(
                name="anonymous_executable_mapping",
                severity=Severity.HIGH,
                category="injection",
                detail=(f"{anonymous_executable} executable mapping(s) without "
                        "a file behind them"),
                evidence={"count": anonymous_executable},
            ))

    def _read_fds(self, report: Inspection, base: str) -> None:
        """Look at the open file descriptors.

        Only the descriptors that have a malicious explanation are
        findings. A deleted file held open is *context* - it is common
        enough to be useless as an alert - so it is counted, not
        reported. Reading another process' ``/proc`` entry is what every
        monitoring tool does, so it is not a finding either.
        """
        directory = f"{base}/fd"
        try:
            names = os.listdir(directory)
        except OSError:
            return
        report.fds = len(names)
        anonymous: list[str] = []
        shared: list[str] = []
        deleted: list[str] = []
        for name in names:
            try:
                target = os.readlink(f"{directory}/{name}")
            except OSError:
                continue
            if target.startswith(ANONYMOUS_FILE_PREFIXES):
                anonymous.append(f"{name} -> {target}")
                report.suspicious_fds.append(f"{name} -> {target}")
            elif target.endswith(" (deleted)"):
                deleted.append(f"{name} -> {target}")
            elif target.startswith("/dev/shm/"):
                shared.append(f"{name} -> {target}")
                report.suspicious_fds.append(f"{name} -> {target}")
        report.deleted_fds = len(deleted)
        if anonymous:
            report.findings.append(Finding(
                name="anonymous_file_descriptor",
                severity=Severity.HIGH,
                category="injection",
                detail=(f"the process holds {len(anonymous)} anonymous memory "
                        "file(s) open - the classic way of handing a payload "
                        "to a process"),
                evidence={"count": len(anonymous), "targets": anonymous[:10]},
            ))
        if shared:
            report.findings.append(Finding(
                name="shared_memory_descriptor",
                severity=Severity.MEDIUM,
                category="staging",
                detail=(f"the process holds {len(shared)} file(s) open in "
                        "/dev/shm - the shared memory of the machine"),
                evidence={"count": len(shared), "targets": shared[:10]},
            ))

    def _read_environment(self, report: Inspection, base: str) -> None:
        try:
            with open(f"{base}/environ", "rb") as handle:
                raw = handle.read(65536)
        except OSError:
            # The environment of another user is not readable - that is
            # normal, and it is not a finding.
            return
        for item in raw.split(b"\x00"):
            if not item:
                continue
            name, _, value = item.partition(b"=")
            key = name.decode(errors="replace")
            if key in DANGEROUS_ENVIRONMENT:
                report.findings.append(Finding(
                    name="loader_hijack_environment",
                    severity=Severity.CRITICAL,
                    category="injection",
                    detail=(f"the environment sets {key} - the loader of the "
                            "process can be redirected to another library"),
                    evidence={"variable": key, "value": value.decode(errors="replace")[:200]},
                ))


def render_report(report: Inspection) -> str:
    """A readable forensic report of one inspection."""
    lines: list[str] = []
    add = lines.append
    add(f"── process {report.pid} ─────────────────────────────")
    if not report.ok:
        add(f"  error: {report.error}")
        return "\n".join(lines)
    add(f"  name       {report.process}")
    add(f"  executable {report.exe}"
        + ("  (DELETED)" if report.exe_deleted else ""))
    if report.cmdline:
        add(f"  command    {report.cmdline[:200]}")
    add(f"  uid        {report.uid}   state {report.state or '?'}")
    add(f"  rss        {report.rss_kb} kB")
    add(f"  maps       {report.maps}   open files {report.fds}")
    if report.tracer_pid:
        add(f"  tracer     {report.tracer_pid}")
    if report.cgroup:
        add(f"  cgroup     {report.cgroup}")
    if report.findings:
        add("")
        add(f"  {len(report.findings)} finding(s):")
        for finding in report.findings:
            add(f"    [{finding.severity.value:8}] {finding.name}: {finding.detail}")
    else:
        add("  no findings")
    return "\n".join(lines)
