"""Kernel-level event collection.

The ``/proc`` scanner is a *sampling* technique: it can only report what
it happens to see. The kernel can do better - it knows about every
``execve`` and every ``fork`` exactly, and it can tell us about them
before the process has had a chance to do anything.

This module implements the highest-fidelity tier that is available
without a BPF compiler:

* **perf tracepoints** - ``sched:sched_process_exec`` and
  ``sched:sched_process_fork`` are read through ``perf_event_open``.
  They deliver the exact executable path and the exact parent of every
  execution, including the ones that live for a single millisecond;
* **a BPF capability probe** - the ``bpf()`` system call is tested with
  a trivial map creation, so the engine can tell the operator whether
  an eBPF data plane is possible on this host at all.

Everything degrades gracefully: when the kernel refuses (no
``CAP_PERFMON``, ``perf_event_paranoid`` too strict, no tracing
filesystem) the collector reports *why* it is unavailable and the engine
keeps using the ``/proc`` scanner.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct
from pathlib import Path
from typing import Any

from ..core.models import Severity, Signal, Stage, now

# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------
PERF_TYPE_TRACEPOINT = 2
PERF_SAMPLE_RAW = 1 << 10
PERF_RECORD_SAMPLE = 9
PERF_RECORD_LOST = 2

PERF_EVENT_OPEN = 298  # x86_64
BPF_MAP_CREATE = 0
BPF_ANY = 0

#: Where the kernel exposes the tracepoint definitions.
TRACING_PATHS = (
    "/sys/kernel/tracing/events",
    "/sys/kernel/debug/tracing/events",
)


def _clock_ticks() -> int:
    return os.sysconf("SC_CLK_TCK") or 100


class PerfEventAttr(ctypes.Structure):
    """The ``perf_event_attr`` structure as the kernel expects it."""

    _fields_ = [
        ("type", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("config", ctypes.c_uint64),
        ("sample_period", ctypes.c_uint64),
        ("sample_type", ctypes.c_uint64),
        ("read_format", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
        ("wakeup_events", ctypes.c_uint32),
        ("bp_type", ctypes.c_uint32),
        ("config1", ctypes.c_uint64),
        ("config2", ctypes.c_uint64),
        ("branch_sample_type", ctypes.c_uint64),
        ("sample_regs_user", ctypes.c_uint64),
        ("sample_stack_user", ctypes.c_uint32),
        ("clockid", ctypes.c_int32),
        ("sample_regs_intr", ctypes.c_uint64),
        ("aux_watermark", ctypes.c_uint32),
        ("sample_max_stack", ctypes.c_uint16),
        ("__reserved_2", ctypes.c_uint16),
        ("aux_sample_size", ctypes.c_uint32),
        ("__reserved_3", ctypes.c_uint32),
        ("sig_data", ctypes.c_uint64),
    ]


class BpfMapAttr(ctypes.Structure):
    """The head of ``union bpf_attr`` for ``BPF_MAP_CREATE``."""

    _fields_ = [
        ("map_type", ctypes.c_uint32),
        ("key_size", ctypes.c_uint32),
        ("value_size", ctypes.c_uint32),
        ("max_entries", ctypes.c_uint32),
        ("map_flags", ctypes.c_uint32),
        ("inner_map_fd", ctypes.c_uint32),
        ("numa_node", ctypes.c_uint32),
        ("map_name", ctypes.c_char * 16),
    ]


def bpf_capability() -> tuple[bool, str]:
    """Probe whether BPF programs could be loaded on this host.

    A tiny map is created and immediately released. If the kernel
    refuses the request, the reason explains what is missing.
    """
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    except OSError as exc:  # pragma: no cover - exotic systems
        return False, f"libc unavailable: {exc}"
    attr = BpfMapAttr()
    attr.map_type = 1          # BPF_MAP_TYPE_HASH
    attr.key_size = 4
    attr.value_size = 4
    attr.max_entries = 1
    attr.map_name = b"ap_probe"
    libc.syscall.restype = ctypes.c_long
    result = libc.syscall(ctypes.c_long(321), ctypes.c_long(BPF_MAP_CREATE),
                          ctypes.byref(attr), ctypes.c_long(ctypes.sizeof(attr)))
    if result >= 0:
        try:
            os.close(result)
        except OSError:
            pass
        return True, "bpf syscall available"
    errno = ctypes.get_errno()
    reasons = {
        1: "EPERM - CAP_BPF or CAP_SYS_ADMIN is required",
        13: "EACCES - permission denied by the kernel",
        95: "EOPNOTSUPP - BPF is disabled in this kernel",
        22: "EINVAL - the kernel rejected the map definition",
    }
    return False, reasons.get(errno, f"errno {errno}")


def perf_paranoid() -> int:
    """The ``perf_event_paranoid`` setting of the kernel."""
    try:
        with open("/proc/sys/kernel/perf_event_paranoid") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return 99


def _find_event(category: str, name: str) -> Path | None:
    """Locate the tracepoint directory of an event."""
    for base in TRACING_PATHS:
        candidate = Path(base) / category / name
        if candidate.is_dir():
            return candidate
    return None


def _read_event_id(directory: Path) -> int:
    with open(directory / "id") as handle:
        return int(handle.read().strip())


def _parse_format(path: Path) -> dict[str, tuple[int, int, bool]]:
    """Parse a tracepoint ``format`` file.

    Returns a mapping of field name to (offset, size, signed).
    """
    fields: dict[str, tuple[int, int, bool]] = {}
    try:
        text = path.read_text()
    except OSError:
        return fields
    for line in text.splitlines():
        if not line.startswith("field:"):
            continue
        pieces = line.split()
        if len(pieces) < 5:
            continue
        name = pieces[0].split(":", 1)[1]
        offset = size = 0
        signed = False
        for piece in pieces[1:]:
            if piece.startswith("offset:"):
                offset = int(piece.split(":", 1)[1])
            elif piece.startswith("size:"):
                size = int(piece.split(":", 1)[1])
            elif piece.startswith("signed:"):
                signed = piece.split(":", 1)[1] == "1"
        fields[name] = (offset, size, signed)
    return fields


def _extract(raw: bytes, fields: dict[str, tuple[int, int, bool]], name: str) -> Any:
    """Read one field out of a raw tracepoint record."""
    entry = fields.get(name)
    if entry is None:
        return None
    offset, size, signed = entry
    if offset >= len(raw):
        return None
    if size == 0:
        # A variable length array: it runs to the end of the record.
        return raw[offset:].split(b"\x00")[0].decode("utf-8", "replace")
    chunk = raw[offset:offset + size]
    if len(chunk) < size:
        return None
    if signed:
        return int.from_bytes(chunk, "little", signed=True)
    return int.from_bytes(chunk, "little")


class KernelEventCollector:
    """Reads execution events straight from the kernel.

    The collector is optional: when the kernel refuses the perf event
    it simply stays inactive and explains why.
    """

    name = "kernel"

    def __init__(self, host: str = "localhost", *,
                 events: tuple[str, ...] = ("sched/sched_process_exec",)) -> None:
        self.host = host
        self.events = events
        self.error = ""
        self.available = False
        self._fds: dict[str, int] = {}
        self._formats: dict[str, dict[str, tuple[int, int, bool]]] = {}
        self._names: dict[str, str] = {}
        self._seen: set[str] = set()
        self.reads = 0
        self.events_seen = 0

    # -- setup -------------------------------------------------------------
    def start(self) -> bool:
        """Open the tracepoints. Returns ``False`` when unavailable."""
        if perf_paranoid() > 0 and not self._has_perfmon():
            self.error = (
                f"perf_event_paranoid={perf_paranoid()} - system wide tracepoints "
                "need CAP_PERFMON or a paranoid setting of 0 or lower"
            )
            self.available = False
            return False
        opened = 0
        errors: list[str] = []
        for spec in self.events:
            category, _, name = spec.partition("/")
            directory = _find_event(category, name)
            if directory is None:
                errors.append(f"{spec}: not exposed by the kernel")
                continue
            try:
                event_id = _read_event_id(directory)
            except (OSError, ValueError) as exc:
                errors.append(f"{spec}: {exc}")
                continue
            fields = _parse_format(directory / "format")
            fd = self._perf_event_open(event_id)
            if fd < 0:
                errors.append(f"{spec}: {self.error}")
                continue
            self._fds[spec] = fd
            self._formats[spec] = fields
            self._names[spec] = name
            opened += 1
        if not opened:
            self.error = "; ".join(errors) or "no tracepoint could be opened"
            self.available = False
            return False
        self.available = True
        self.error = "; ".join(errors)
        return True

    @staticmethod
    def _has_perfmon() -> bool:
        """Whether the process may open system wide perf events."""
        try:
            with open("/proc/self/status") as handle:
                for line in handle:
                    if line.startswith("CapEff:"):
                        value = int(line.split()[1], 16)
                        # CAP_PERFMON is bit 38, CAP_SYS_ADMIN is bit 21.
                        return bool(value & (1 << 38)) or bool(value & (1 << 21))
        except (OSError, ValueError, IndexError):
            pass
        return False

    def _perf_event_open(self, event_id: int) -> int:
        try:
            libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        except OSError as exc:  # pragma: no cover - exotic systems
            self.error = f"libc unavailable: {exc}"
            return -1
        attr = PerfEventAttr()
        attr.type = PERF_TYPE_TRACEPOINT
        attr.size = ctypes.sizeof(PerfEventAttr)
        attr.config = event_id
        attr.sample_type = PERF_SAMPLE_RAW
        attr.sample_period = 1
        attr.wakeup_events = 1
        attr.disabled = 1
        libc.syscall.restype = ctypes.c_long
        fd = libc.syscall(ctypes.c_long(PERF_EVENT_OPEN),
                          ctypes.byref(attr), ctypes.c_long(-1), ctypes.c_long(0),
                          ctypes.c_long(-1), ctypes.c_long(0))
        if fd < 0:
            errno = ctypes.get_errno()
            reasons = {1: "EPERM", 13: "EACCES", 22: "EINVAL", 19: "ENODEV"}
            self.error = f"perf_event_open failed: {reasons.get(errno, errno)}"
            return -1
        # Enable the event.
        ioctl_enable = 0x2400
        libc.ioctl(ctypes.c_long(fd), ctypes.c_long(ioctl_enable), ctypes.c_long(0))
        return fd

    # -- reading -----------------------------------------------------------
    def poll(self) -> list[Signal]:
        """Read the events that the kernel has queued."""
        if not self._fds:
            return []
        signals: list[Signal] = []
        for spec, fd in list(self._fds.items()):
            signals.extend(self._drain(spec, fd))
        return signals

    def _drain(self, spec: str, fd: int) -> list[Signal]:
        signals: list[Signal] = []
        try:
            data = os.read(fd, 1 << 20)
        except BlockingIOError:
            return signals
        except OSError as exc:
            self.error = f"read failed: {exc}"
            return signals
        if not data:
            return signals
        self.reads += 1
        offset = 0
        fields = self._formats.get(spec, {})
        while offset + 8 <= len(data):
            record_type, _misc, size = struct.unpack_from("<IHH", data, offset)
            if size < 8 or offset + size > len(data):
                break
            body = data[offset + 8: offset + size]
            offset += size
            if record_type == PERF_RECORD_LOST:
                continue
            if record_type != PERF_RECORD_SAMPLE:
                continue
            signal = self._decode(spec, body, fields)
            if signal is not None:
                signals.append(signal)
        return signals

    def _decode(self, spec: str, body: bytes,
                fields: dict[str, tuple[int, int, bool]]) -> Signal | None:
        """Turn a perf sample into a signal."""
        if len(body) < 8:
            return None
        raw_size, raw_offset = struct.unpack_from("<II", body, 0)
        start = 8 + raw_offset
        raw = body[start:start + raw_size]
        if len(raw) < raw_size:
            return None
        filename = _extract(raw, fields, "filename") or ""
        pid = _extract(raw, fields, "pid") or 0
        old_pid = _extract(raw, fields, "old_pid") or 0
        if not filename:
            return None
        key = f"{spec}:{pid}:{filename}"
        if key in self._seen:
            return None
        self._seen.add(key)
        if len(self._seen) > 20_000:
            self._seen.clear()
        self.events_seen += 1
        return Signal(
            ts=now(), collector=self.name, host=self.host,
            category="process", action="process_exec",
            stage_hint=Stage.PATH, severity_hint=Severity.INFO,
            entities={
                "pid": pid, "ppid": old_pid,
                "process": os.path.basename(filename),
                "exe": filename, "cmdline": filename,
                "uid": -1, "src_ip": "",
            },
            attrs={"source": "perf_tracepoint", "tracepoint": spec},
            raw=f"exec {filename}",
        )

    # -- teardown ----------------------------------------------------------
    def stop(self) -> None:
        for fd in self._fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        self._fds.clear()

    def stats(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "error": self.error,
            "tracepoints": sorted(self._fds),
            "reads": self.reads,
            "events": self.events_seen,
        }
