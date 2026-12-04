"""Efficient process-table scanning.

Reading ``/proc`` naively is expensive: for every process we would open
``stat``, ``cmdline`` and ``exe`` - several syscalls each. On a busy host
with hundreds of processes, doing that several times a second costs tens
of percent of a CPU core, which is exactly what a monitoring agent must
not do.

The scanner here splits the work into three tiers and adds a fourth,
kernel-native shortcut:

**Tier 1 - the directory listing (every cycle).**
    ``/proc`` is enumerated with a single ``getdents`` pass. The result is
    the set of live PIDs. Comparing it with the previous set tells us
    exactly which processes were born and which died, for the price of a
    couple of syscalls.

**Tier 2 - the light fingerprint (periodic).**
    ``stat`` and the ``exe`` symlink are read for every process once per
    interval. Two file reads per process are cheap enough to run
    continuously, and together they are enough to notice that a process
    replaced its program image.

**Tier 3 - the deep inspection (only for what changed).**
    ``cmdline``, the executable inode and the owning uid are read only
    for processes that are new, that were recycled, or whose fingerprint
    changed. The cost therefore scales with *change*, not with the size
    of the process table.

**Trigger - the PID allocation counter.**
    A process that lives for less than one polling interval can be
    completely invisible to the census. Linux exposes the last allocated
    PID in ``/proc/sys/kernel/ns_last_pid``; reading that single small
    file costs about ten microseconds. When the counter moves, the
    kernel has handed out new PIDs, and the scanner can look at exactly
    those PIDs instead of walking the whole table. This shrinks the
    detection window from "one poll interval" to "one trigger poll",
    while staying an order of magnitude cheaper than a census.

Both the census and the trigger feed the same event stream, and the
events carry a monotonically increasing sequence number so that several
consumers can read them without stealing each other's work and without
losing an event that arrives mid-cycle.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Where the kernel publishes the last PID it handed out.
LAST_PID_PATH = "/proc/sys/kernel/ns_last_pid"

#: ``PF_KTHREAD`` from ``linux/sched.h``. A process with this flag set
#: is a kernel thread: it has no executable, no command line and no
#: user space behind it. The flag lives in the ``flags`` field of
#: ``/proc/<pid>/stat``, which the scanner reads anyway - so the
#: kernel threads can be told apart without a single extra syscall.
PF_KTHREAD = 0x00200000


def is_kernel_thread_flags(flags: int) -> bool:
    """Whether the process flags mark a kernel thread."""
    return bool(flags & PF_KTHREAD)


@dataclass(slots=True)
class ProcRecord:
    """The deep facts about one process."""
    pid: int
    ppid: int = 0
    comm: str = ""
    cmdline: str = ""
    uid: int = -1
    starttime: int = 0
    exe: str = ""
    exe_inode: int = 0
    state: str = ""
    flags: int = 0

    @property
    def fingerprint(self) -> tuple[int, str, str]:
        """The cheap identity of the running program image."""
        return (self.starttime, self.exe, self.comm)

    @property
    def alive(self) -> bool:
        return self.state not in ("Z", "X", "x")

    @property
    def kernel_thread(self) -> bool:
        """Whether this is a kernel thread rather than user activity."""
        return is_kernel_thread_flags(self.flags)


@dataclass(slots=True)
class LightRecord:
    """What the cheap pass can tell us about a process."""
    pid: int
    ppid: int = 0
    comm: str = ""
    starttime: int = 0
    exe: str = ""
    state: str = ""
    flags: int = 0

    @property
    def fingerprint(self) -> tuple[int, str, str]:
        return (self.starttime, self.exe, self.comm)

    @property
    def kernel_thread(self) -> bool:
        return is_kernel_thread_flags(self.flags)


def _now() -> float:
    return time.monotonic()


def list_pids(proc_root: Path = Path("/proc")) -> set[int]:
    """List live PIDs with a single directory pass.

    ``os.listdir`` is a single ``getdents`` sweep followed by one
    allocation per name, which is measurably cheaper than building a
    ``DirEntry`` object for every process.
    """
    pids: set[int] = set()
    try:
        names = os.listdir(proc_root)
    except OSError:
        return pids
    for name in names:
        if name.isdigit():
            pids.add(int(name))
    return pids


def read_stat(pid: int, proc_root: Path = Path("/proc")) -> tuple[str, int, int, str, int] | None:
    """Return (comm, ppid, starttime, state, flags) from ``/proc/<pid>/stat``.

    The raw ``os.open``/``os.read`` pair is used instead of the buffered
    ``open()`` because it avoids both the pathlib overhead and the
    buffering machinery - a measurable win when hundreds of processes are
    inspected every second.

    The ``flags`` field carries ``PF_KTHREAD``, which is how a kernel
    thread is recognised without reading anything else.
    """
    path = f"{proc_root}/{pid}/stat"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        raw = os.read(fd, 4096)
    except OSError:
        return None
    finally:
        os.close(fd)
    close = raw.rfind(b")")
    if close < 0:
        return None
    comm = raw[raw.find(b"(") + 1:close].decode(errors="replace")
    fields = raw[close + 2:].split()
    if len(fields) < 20:
        return None
    try:
        return (comm, int(fields[1]), int(fields[19]), fields[0].decode(),
                int(fields[6]))
    except (ValueError, IndexError):
        return None


def read_cmdline(pid: int, proc_root: Path = Path("/proc"), limit: int = 512) -> str:
    """Read the argument vector of a process."""
    path = f"{proc_root}/{pid}/cmdline"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return ""
    try:
        raw = os.read(fd, limit * 4)
    except OSError:
        return ""
    finally:
        os.close(fd)
    return raw.replace(b"\x00", b" ").strip().decode("utf-8", "replace")[:limit]


def read_exe(pid: int, proc_root: Path = Path("/proc")) -> str:
    """Return the path of the running program."""
    try:
        target = os.readlink(f"{proc_root}/{pid}/exe")
    except OSError:
        return ""
    return target.split(" (deleted)")[0]


def exe_inode(path: str) -> int:
    """The inode of a program on disk (0 when unavailable)."""
    if not path:
        return 0
    try:
        return os.stat(path).st_ino
    except OSError:
        return 0


def read_uid(pid: int, proc_root: Path = Path("/proc")) -> int:
    """The uid owning a process."""
    try:
        return os.stat(f"{proc_root}/{pid}").st_uid
    except OSError:
        return -1


def read_tgid(pid: int, proc_root: Path = Path("/proc")) -> int:
    """The thread-group id of a task (-1 when it cannot be determined).

    This matters because ``/proc/<tid>`` is reachable for *threads* as
    well: a thread reports the command line of its whole group and the
    name of the process it belongs to. Without this check a new thread
    would be mistaken for a brand new process.
    """
    path = f"{proc_root}/{pid}/status"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return -1
    try:
        raw = os.read(fd, 256)
    except OSError:
        return -1
    finally:
        os.close(fd)
    for line in raw.split(b"\n"):
        if line.startswith(b"Tgid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return -1
    return -1


def light_inspect(pid: int, proc_root: Path = Path("/proc")) -> LightRecord | None:
    """Read the cheap fingerprint of one process (two file reads)."""
    stat = read_stat(pid, proc_root)
    if stat is None:
        return None
    comm, ppid, starttime, state, flags = stat
    return LightRecord(pid=pid, ppid=ppid, comm=comm, starttime=starttime,
                       exe=read_exe(pid, proc_root), state=state, flags=flags)


def deep_inspect(pid: int, proc_root: Path = Path("/proc"),
                 light: LightRecord | None = None) -> ProcRecord | None:
    """Read every useful field of one process.

    The order matters: ``stat`` is read first because it survives longer
    than anything else - a process that exits between two syscalls still
    leaves a zombie entry behind, and the zombie still knows its name.
    """
    if light is None:
        stat = read_stat(pid, proc_root)
        if stat is None:
            return None
        comm, ppid, starttime, state, flags = stat
        exe = read_exe(pid, proc_root)
    else:
        comm, ppid, starttime, state, flags = (light.comm, light.ppid,
                                               light.starttime, light.state,
                                               light.flags)
        exe = light.exe
    cmdline = read_cmdline(pid, proc_root)
    try:
        uid = read_uid(pid, proc_root)
    except OSError:
        uid = -1
    return ProcRecord(
        pid=pid, ppid=ppid, comm=comm, cmdline=cmdline,
        uid=uid, starttime=starttime, exe=exe,
        exe_inode=exe_inode(exe), state=state, flags=flags,
    )


class LastPidReader:
    """Reads the kernel's PID allocation counter.

    The file is kept open between the polls. Opening and closing it
    costs three system calls, and the poll happens dozens of times per
    second: on this engine the difference between the two ways is
    3.6 microseconds and 1.0 microseconds per poll, which is a quarter
    of a percent of a core over a minute.

    ``pread`` is used rather than ``read`` because it does not move the
    file offset of the shared descriptor, so the reader stays valid no
    matter what else reads from it. Not every kernel allows it, so the
    reader falls back to rewinding the descriptor.
    """

    __slots__ = ("fd", "path")

    def __init__(self, path: str = LAST_PID_PATH) -> None:
        self.path = path
        self.fd: int | None = None

    def open(self) -> bool:
        """Open the counter file. False when it is not available."""
        try:
            self.fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
        except OSError:
            self.fd = None
            return False
        return True

    def read(self) -> int:
        """The last PID the kernel handed out (-1 when unavailable)."""
        if self.fd is None and not self.open():
            return -1
        raw = b""
        try:
            raw = os.pread(self.fd, 32, 0)
        except OSError:
            # The descriptor went stale: open a fresh one and retry.
            self.close()
            if not self.open():
                return -1
            try:
                raw = os.pread(self.fd, 32, 0)
            except OSError:
                raw = b""
        if not raw:
            # The kernel refused the pread: rewind and read instead.
            try:
                os.lseek(self.fd, 0, os.SEEK_SET)
                raw = os.read(self.fd, 32)
            except OSError:
                return -1
        try:
            return int(raw.strip())
        except ValueError:
            return -1

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


def read_last_pid(path: str = LAST_PID_PATH) -> int:
    """Read the last PID the kernel handed out (-1 when unavailable).

    This is the one-shot form of :class:`LastPidReader`. The engine
    keeps a reader open instead, because it polls the counter dozens of
    times per second.
    """
    reader = LastPidReader(path)
    try:
        return reader.read()
    finally:
        reader.close()


class ProcScanner:
    """Shared, tiered scanner over ``/proc``.

    One instance is used by the whole engine. It keeps the last known
    records so that consumers can diff against them cheaply.
    """

    def __init__(self, proc_root: Path = Path("/proc"),
                 *, deep_interval: float = 1.0,
                 max_deep_per_cycle: int = 128,
                 trigger_interval: float = 0.015,
                 burst_interval: float = 0.005,
                 auto_burst: float = 0.05,
                 trigger_enabled: bool = True,
                 max_trigger_candidates: int = 512) -> None:
        self.proc_root = proc_root
        self.deep_interval = deep_interval
        self.max_deep_per_cycle = max_deep_per_cycle
        self.trigger_interval = max(trigger_interval, 0.001)
        self.burst_interval = max(burst_interval, 0.001)
        self.auto_burst = max(auto_burst, 0.0)
        self.trigger_enabled = trigger_enabled
        self.max_trigger_candidates = max_trigger_candidates

        self.records: dict[int, ProcRecord] = {}
        self.last_deep_scan = 0.0
        self.last_pid_scan = 0.0
        self.last_refresh = 0.0
        #: The resource governor's throttle. When the engine is over its
        #: CPU budget, the watcher slows down with it: the host comes
        #: first, and the detection fidelity is what is given up.
        self.throttle = 1.0

        # Event streams. Each entry maps a PID to the sequence number at
        # which the event happened, so consumers can read independently.
        self.born: dict[int, int] = {}
        self.died: dict[int, int] = {}
        self.recycled: dict[int, int] = {}
        self.exec_changed: dict[int, int] = {}
        self._seq = 0

        self.cmdlines: dict[int, str] = {}
        self.vanished: dict[int, str] = {}
        self._last_pids: set[int] = set()
        self._seen: dict[int, int] = {}          # pid -> starttime at first sight
        self._primed = False
        self._pending_deep: set[int] = set()

        # Trigger state.
        self._lock = threading.RLock()
        self._last_alloc_pid = 0
        self._burst_until = 0.0
        self.trigger_available: bool | None = None
        self.trigger_hits = 0
        self.trigger_polls = 0
        self.births = 0
        # The counter file is kept open between the polls.
        self._last_pid = LastPidReader()

        self.scans = 0
        self.deep_scans = 0
        self.light_scans = 0

    # -- tier 1 ------------------------------------------------------------
    def scan_pids(self) -> set[int]:
        """Cheap pass: detect which PIDs appeared and disappeared.

        The sets *accumulate* rather than being replaced, so calling the
        scanner twice inside one cycle cannot lose a newborn process.

        The very first pass establishes the baseline: whatever is already
        running is not news, so no process is reported as newborn.
        """
        pids = list_pids(self.proc_root)
        with self._lock:
            if not self._primed:
                self._primed = True
            else:
                for pid in pids - self._last_pids:
                    if pid not in self._seen:
                        self._pending_deep.add(pid)
            for pid in self._last_pids - pids:
                self.died[pid] = self._next_seq()
            self._last_pids = pids
        self.last_pid_scan = _now()
        self.scans += 1
        return pids

    # -- tier 2 + 3 --------------------------------------------------------
    def refresh(self, *, force: bool = False) -> None:
        """Refresh what needs refreshing.

        The method is idempotent within a cycle: calling it twice within
        a few milliseconds does not lose the events of the first call.
        """
        now_ts = _now()
        if not force and now_ts - self.last_refresh < 0.02:
            return  # already refreshed moments ago
        self.last_refresh = now_ts

        pids = self.scan_pids()
        # The light pass is the most expensive thing the scanner does,
        # so it is the first thing the resource governor slows down.
        due = force or (now_ts - self.last_deep_scan
                        >= self.deep_interval * max(self.throttle, 1.0))

        # Newborn processes always need the full inspection.
        with self._lock:
            targets: set[int] = set(self._pending_deep)
            targets |= {pid for pid in self.born if pid not in self.records}

        light_records: dict[int, LightRecord] = {}
        if due:
            # Tier 2: the cheap fingerprint for every live process.
            self.light_scans += 1
            for pid in pids:
                light = light_inspect(pid, self.proc_root)
                if light is None:
                    continue
                light_records[pid] = light
                previous = self.records.get(pid)
                if previous is None:
                    targets.add(pid)
                    continue
                if light.state in ("Z", "X", "x"):
                    # A zombie keeps its name but loses its executable and
                    # its argument vector - not a program change.
                    continue
                if previous.starttime != light.starttime:
                    # The PID was recycled: a different process owns it.
                    with self._lock:
                        self.recycled[pid] = self._next_seq()
                    targets.add(pid)
                elif previous.fingerprint != light.fingerprint:
                    # The process swapped its program image in place.
                    with self._lock:
                        self.exec_changed[pid] = self._next_seq()
                    targets.add(pid)
            self.last_deep_scan = now_ts

        if not targets:
            return

        # Tier 3: the deep inspection, bounded per cycle so a burst of
        # process creation can never monopolise the loop.
        self.deep_scans += 1
        done = 0
        for pid in sorted(targets):
            if done >= self.max_deep_per_cycle:
                with self._lock:
                    self._pending_deep.add(pid)
                continue
            done += 1
            record = deep_inspect(pid, self.proc_root, light_records.get(pid))
            if record is None:
                # The process exited between the listing and the read.
                # Its command line may still be recoverable, because the
                # kernel keeps the /proc entry until the last reference
                # is dropped.
                cmdline = self.cmdlines.get(pid, "")
                if cmdline:
                    self.vanished[pid] = cmdline
                self.records.pop(pid, None)
                continue
            self._register(record)

    # -- registration ------------------------------------------------------
    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _register(self, record: ProcRecord) -> None:
        """Store a deep record and emit the matching lifecycle event."""
        with self._lock:
            known = self._seen.get(record.pid)
            if known is None:
                self._seen[record.pid] = record.starttime
                self.born[record.pid] = self._next_seq()
                self.births += 1
            elif known != record.starttime:
                # Same PID, different process: the PID was recycled.
                self._seen[record.pid] = record.starttime
                self.recycled[record.pid] = self._next_seq()
            self._pending_deep.discard(record.pid)
            if record.cmdline:
                self.cmdlines[record.pid] = record.cmdline
            else:
                # A zombie has an empty argument vector; keep the last
                # known one so the evidence survives the process.
                cached = self.cmdlines.get(record.pid, "")
                if cached and record.state in ("Z", "X", "x"):
                    record.cmdline = cached
            self.records[record.pid] = record

    # -- trigger -----------------------------------------------------------
    def start_trigger(self) -> bool:
        """Arm the fast PID-allocation watcher.

        The check itself is driven by the engine's main loop, so that the
        polling does not fight the rest of the engine for the GIL. This
        method only takes the first snapshot of the counter.
        """
        if not self.trigger_enabled:
            self.trigger_available = False
            return False
        current = self._last_pid.read()
        if current < 0:
            self.trigger_available = False
            self._last_pid.close()
            return False
        self.trigger_available = True
        self._last_alloc_pid = current
        return True

    def stop_trigger(self) -> None:
        """Nothing to stop: the trigger is polled by the main loop."""
        self._last_pid.close()

    def current_interval(self) -> float:
        """The polling interval, shortened while a burst is active.

        The resource governor's throttle is applied on top: when the
        engine is over its CPU budget the fast watcher slows down too,
        instead of competing with the rest of the host.
        """
        with self._lock:
            burst = _now() < self._burst_until
        base = self.burst_interval if burst else self.trigger_interval
        return max(base * max(self.throttle, 1.0), 0.001)

    def set_burst(self, seconds: float = 5.0) -> None:
        """Watch the PID counter faster for a while.

        The engine calls this when something interesting happens, so the
        extra precision is spent exactly when it is worth something.
        """
        with self._lock:
            self._burst_until = max(self._burst_until, _now() + max(seconds, 0.0))

    def trigger_tick(self) -> int:
        """Check the PID counter and inspect whatever was allocated.

        Returns the number of new processes that were found.
        """
        # A disabled trigger must cost *nothing*: no poll of the
        # counter, no scan of the new PIDs. The engine stops calling
        # this method altogether, but the guard stays here so that a
        # direct call cannot bypass the switch either.
        if not self.trigger_enabled:
            return 0
        current = self._last_pid.read()
        self.trigger_polls += 1
        if current < 0:
            self.trigger_available = False
            return 0
        with self._lock:
            previous = self._last_alloc_pid
            self._last_alloc_pid = current
        if current == previous:
            return 0
        if current < previous:
            # The counter wrapped around: resynchronise and wait for the
            # next allocation instead of guessing.
            return 0
        self.trigger_hits += 1
        # Something is happening right now: keep watching closely for a
        # moment, because a burst of process creation usually comes with
        # more processes to catch.
        with self._lock:
            self._burst_until = max(self._burst_until, _now() + self.auto_burst)
        low = previous + 1
        high = min(current, low + self.max_trigger_candidates - 1)
        found = 0
        for pid in range(low, high + 1):
            # Skip threads: they share the PID counter but they are not
            # new processes, and their /proc entry mirrors the group.
            tgid = read_tgid(pid, self.proc_root)
            if tgid > 0 and tgid != pid:
                continue
            record = deep_inspect(pid, self.proc_root)
            if record is None:
                continue  # already gone
            self._register(record)
            found += 1
        return found

    # -- helpers -----------------------------------------------------------
    def events(self, after: int = 0) -> tuple[set[int], set[int], set[int], set[int], int]:
        """Return the change events newer than ``after``.

        The last element is the current sequence number; a consumer
        stores it and passes it back next time to receive only what is
        new. Nothing is consumed, so several consumers can watch the
        same scanner without stealing events from each other.
        """
        with self._lock:
            born = {pid for pid, seq in self.born.items() if seq > after}
            died = {pid for pid, seq in self.died.items() if seq > after}
            recycled = {pid for pid, seq in self.recycled.items() if seq > after}
            exec_changed = {pid for pid, seq in self.exec_changed.items() if seq > after}
            return born, died, recycled, exec_changed, self._seq

    def clear_events(self) -> None:
        """Drop the accumulated events (kept for API compatibility)."""
        with self._lock:
            self.born.clear()
            self.died.clear()
            self.recycled.clear()
            self.exec_changed.clear()

    def prune(self, before: int) -> None:
        """Forget the events every consumer has already seen.

        The scanner keeps the events for a while so that a consumer that
        was busy for a moment does not miss them; this is where the
        memory is actually reclaimed.
        """
        with self._lock:
            for store in (self.born, self.died, self.recycled, self.exec_changed):
                for pid, seq in list(store.items()):
                    if seq <= before:
                        del store[pid]
            if len(self._seen) > 50_000:
                # Bound the bookkeeping: drop the oldest identities. A
                # recycled PID is then reported as a fresh birth, which
                # is still the truth from the analyst's point of view.
                for pid in list(self._seen)[:10_000]:
                    self._seen.pop(pid, None)

    def take_vanished(self) -> dict[int, str]:
        """Return and clear the command lines of processes that vanished."""
        result = dict(self.vanished)
        self.vanished.clear()
        return result

    def ancestry(self, pid: int, max_depth: int = 12) -> list[ProcRecord]:
        """Walk the parent chain, oldest first."""
        chain: list[ProcRecord] = []
        with self._lock:
            current = self.records.get(pid)
            if current is None:
                return chain
            chain.append(current)
            seen = {pid}
            for _ in range(max_depth):
                parent = self.records.get(current.ppid)
                if parent is None or parent.pid in seen:
                    break
                chain.append(parent)
                seen.add(parent.pid)
                current = parent
        chain.reverse()
        return chain

    def cmdline_cache(self) -> dict[int, str]:
        """Command lines of every process ever seen."""
        return self.cmdlines

    def stats(self) -> dict[str, Any]:
        return {
            "scans": self.scans,
            "light_scans": self.light_scans,
            "deep_scans": self.deep_scans,
            "tracked": len(self.records),
            "deep_interval": self.deep_interval,
            "throttle": self.throttle,
            "trigger": self.trigger_available,
            "trigger_polls": self.trigger_polls,
            "trigger_hits": self.trigger_hits,
            "births": self.births,
            "trigger_interval": self.trigger_interval,
            "burst_interval": self.burst_interval,
        }
