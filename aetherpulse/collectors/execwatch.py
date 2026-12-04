"""Fast process-execution detection.

Built on :mod:`aetherpulse.procscan`, so the cost scales with *change*
rather than with the size of the process table.

Three kinds of execution are detected:

* **birth** - a new PID appeared;
* **recycling** - a known PID now belongs to a different process (its
  kernel ``starttime`` changed);
* **in-place exec** - the process kept its PID but swapped its program
  image (the ``exe`` inode changed, or the command line changed while
  the binary stayed the same, as happens with interpreted scripts).

Every detection carries the full argument vector, because the argv is the
evidence an analyst actually needs.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..core.models import Severity, Signal, Stage, now
from ..support.users import username_for
from .procscan import ProcScanner

# Processes whose appearance is normal churn and should not be reported.
IGNORABLE_COMMONS = {
    "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-resolved",
    "dbus-daemon", "dbus-broker", "polkitd", "agetty", "sshd", "cron",
    "rsyslogd", "irqbalance", "snapd", "packagekitd", "unattended-upgr",
    "gdm", "gnome-shell", "pipewire", "pulseaudio", "tracker-miner-fs-3",
    "updatedb", "man-db", "kworker", "ksoftirqd", "migration",
}


class ExecWatcher:
    """Detects process executions and executable replacements."""

    name = "exec"

    def __init__(self, host: str = "localhost", scanner: ProcScanner | None = None,
                 proc_root: Path = Path("/proc"),
                 *, ignore: Iterable[str] | None = None,
                 collect_kernel_threads: bool = False) -> None:
        self.host = host
        self.proc_root = proc_root
        self.ignore = set(ignore or IGNORABLE_COMMONS)
        #: The kernel threads are the kernel's own plumbing: they cannot
        #: be the source of a user space intrusion and they make up half
        #: of the process events on a busy host. They are skipped by
        #: default - but they can be kept, for the rare case where the
        #: kernel itself is what is being investigated.
        self.collect_kernel_threads = collect_kernel_threads
        self._owns_scanner = scanner is None
        self.scanner = scanner or ProcScanner(proc_root)
        self._reported: set[str] = set()
        self._cursor = 0
        self._primed = False

    def _skip(self, record: Any) -> bool:
        """Whether this process is not worth a signal."""
        if record.comm in self.ignore:
            return True
        if not self.collect_kernel_threads:
            if getattr(record, "kernel_thread", False):
                return True
            # The fallback for collectors that do not provide the flag.
            from ..detection.behaviour import is_kernel_thread
            if is_kernel_thread(record.comm, record.ppid):
                return True
        return False

    def poll(self) -> list[Signal]:
        """Return signals for newly started and newly re-executed processes."""
        # The scanner is idempotent within a cycle: a second call inside
        # the same cycle is a no-op, so it is safe to call it here even
        # when the engine drives the shared instance.
        self.scanner.refresh()
        ts = now()
        # Read the events with a cursor: every consumer sees the same
        # events, and nothing is lost if a new process appears while the
        # cycle is still running.
        born, _died, recycled, exec_changed, cursor = self.scanner.events(after=self._cursor)
        self._cursor = cursor
        vanished = self.scanner.vanished
        signals: list[Signal] = []
        # The very first census reports every process that was already
        # running. Those are *state*, not *events*, so they are marked
        # as such: the graph wants them, but the sequence miner must not
        # mistake the snapshot for a chain of events.
        initial = not self._primed
        self._primed = True

        for pid in sorted(born):
            record = self.scanner.records.get(pid)
            if record is None:
                # The process already exited. Recover its argv from the cache.
                cmdline = vanished.get(pid, "") or self.scanner.cmdline_cache().get(pid, "")
                if not cmdline:
                    continue
                comm = os.path.basename(cmdline.split()[0]) if cmdline else "?"
                if comm in self.ignore:
                    continue
                signals.append(self._vanished_signal(pid, cmdline, comm, ts, initial))
                continue
            if self._skip(record):
                continue
            signals.append(self._signal(record, ts, "process_start", initial))
        for pid in sorted(recycled):
            if pid in born:
                continue
            record = self.scanner.records.get(pid)
            if record is None or self._skip(record):
                continue
            signals.append(self._signal(record, ts, "process_start", initial))

        for pid in sorted(exec_changed):
            record = self.scanner.records.get(pid)
            if record is None or self._skip(record):
                continue
            signals.append(self._signal(record, ts, "process_exec", initial))

        return signals

    # -- signal construction ----------------------------------------------
    def _signal(self, record: Any, ts: float, action: str,
                initial: bool = False) -> Signal:
        entities = {
            "pid": record.pid, "ppid": record.ppid,
            "process": record.comm, "uid": record.uid,
            "cmdline": record.cmdline[:256], "src_ip": "",
            "state": record.state, "exe": record.exe,
            "user": username_for(record.uid),
            # The kernel threads are told apart here, so that the
            # behavioural graph and the sequence model do not have to
            # guess from the name.
            "kernel_thread": bool(getattr(record, "kernel_thread", False)),
        }
        # The parent is the anchor of every parent-child anomaly rule, so
        # it is resolved while the process is still fresh.
        parent = self.scanner.records.get(record.ppid)
        if parent is not None:
            entities["parent_process"] = parent.comm
            entities["parent_exe"] = parent.exe
            entities["parent_cmdline"] = parent.cmdline[:256]
        else:
            entities["parent_process"] = ""
            entities["parent_exe"] = ""
            entities["parent_cmdline"] = ""
        return Signal(
            ts=ts, collector=self.name, host=self.host,
            category="process", action=action,
            stage_hint=Stage.PATH, severity_hint=Severity.INFO,
            entities=entities,
            attrs={"starttime": record.starttime, "source": "proc",
                   "initial": initial},
            raw=f"{record.comm}({record.pid}): {record.cmdline[:200]}",
        )

    def _vanished_signal(self, pid: int, cmdline: str, comm: str, ts: float,
                         initial: bool = False) -> Signal:
        return Signal(
            ts=ts, collector=self.name, host=self.host,
            category="process", action="process_start",
            stage_hint=Stage.PATH, severity_hint=Severity.INFO,
            entities={
                "pid": pid, "process": comm, "uid": -1,
                "cmdline": cmdline[:256], "src_ip": "",
            },
            attrs={"source": "proc", "vanished": True, "initial": initial},
            raw=cmdline[:200],
        )

    def cmdline_cache(self) -> dict[int, str]:
        """The cached command lines, for sharing with other collectors."""
        return self.scanner.cmdline_cache()

    @property
    def cursor(self) -> int:
        """The sequence number of the last event this watcher consumed."""
        return self._cursor
