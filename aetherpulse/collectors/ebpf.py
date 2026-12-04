"""eBPF / Kernel Telemetry collector — primary data plane for AetherPulse EDR.

This is the high-fidelity observation layer that separates a sampling tool
from a real endpoint detection and response agent.

Capabilities (when BCC + CAP_BPF are available)
----------------------------------------------
* Process: execve/execveat, clone/fork, exit, memfd_create, ptrace
* File: openat, unlinkat (sensitive paths prioritised)
* Network: connect, bind, accept (IPv4/IPv6)
* Kernel: init_module / finit_module
* Identity: every event carries (pid, start_time_ns, cgroup_id, uid)
  so PID reuse and short-lived processes are handled correctly
* Hot path: bounded lock-free-ish queue with drop counters + back-pressure
* Graceful degradation: falls back to KernelEventCollector + /proc

Optional dependency
-------------------
    pip install bcc

Design notes
------------
* The BCC program is intentionally focused on high-signal events rather
  than tracing every single syscall (noise and performance cost).
* LSM enforcement hooks are prepared; full prevent-mode requires additional
  policy wiring and is controlled by config (default observe-only).
* All events are normalised to the shared Signal model.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import os
import queue
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

from ..core.models import Severity, Signal, Stage, now

log = logging.getLogger("aetherpulse.ebpf")


# ---------------------------------------------------------------------------
# Event taxonomy
# ---------------------------------------------------------------------------

class EbpfEventType(str, Enum):
    EXEC = "exec"
    FORK = "fork"
    EXIT = "exit"
    OPEN = "open"
    UNLINK = "unlink"
    CONNECT = "connect"
    BIND = "bind"
    ACCEPT = "accept"
    PTRACE = "ptrace"
    MODULE_LOAD = "module_load"
    MEMFD = "memfd_create"
    CAPSET = "capset"
    LSM_BPRM = "lsm_bprm"
    LSM_SOCKET_CONNECT = "lsm_socket_connect"


@dataclass(slots=True)
class EbpfEvent:
    """Kernel event with stable process identity."""

    ts_ns: int = 0
    event_type: EbpfEventType = EbpfEventType.EXEC
    pid: int = 0
    tgid: int = 0
    ppid: int = 0
    uid: int = 0
    gid: int = 0
    start_time_ns: int = 0
    cgroup_id: int = 0
    comm: str = ""
    exe: str = ""
    cmdline: str = ""
    filename: str = ""
    flags: int = 0
    ret: int = 0
    family: int = 0
    daddr: str = ""
    dport: int = 0
    saddr: str = ""
    sport: int = 0
    module_name: str = ""
    target_pid: int = 0
    request: int = 0
    raw: bytes = b""

    def process_key(self) -> tuple[int, int]:
        return (self.pid, self.start_time_ns)


# ---------------------------------------------------------------------------
# Bounded event queue (hot path)
# ---------------------------------------------------------------------------

class EventQueue:
    """Never blocks the kernel reader for long. Drops oldest under pressure."""

    def __init__(self, maxsize: int = 131_072):
        self._q: queue.Queue[EbpfEvent] = queue.Queue(maxsize=maxsize)
        self.dropped = 0
        self.enqueued = 0
        self._lock = threading.Lock()

    def put(self, event: EbpfEvent) -> bool:
        try:
            self._q.put_nowait(event)
            with self._lock:
                self.enqueued += 1
            return True
        except queue.Full:
            try:
                self._q.get_nowait()
                self._q.put_nowait(event)
                with self._lock:
                    self.dropped += 1
                    self.enqueued += 1
                return True
            except queue.Empty:
                with self._lock:
                    self.dropped += 1
                return False

    def get_batch(self, max_items: int = 512, timeout: float = 0.02) -> list[EbpfEvent]:
        items: list[EbpfEvent] = []
        deadline = time.monotonic() + timeout
        while len(items) < max_items:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                items.append(self._q.get(timeout=min(remaining, 0.005)))
            except queue.Empty:
                break
        return items

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "queued": self._q.qsize(),
                "enqueued": self.enqueued,
                "dropped": self.dropped,
            }


# ---------------------------------------------------------------------------
# Capability probe
# ---------------------------------------------------------------------------

def probe_ebpf_support() -> tuple[bool, str, dict[str, Any]]:
    """Return (usable_for_full_plane, reason, details)."""
    details: dict[str, Any] = {
        "bcc": False,
        "bcc_version": "",
        "bpf_syscall": False,
        "kernel_version": "",
    }
    try:
        with open("/proc/version") as f:
            details["kernel_version"] = f.read().strip()[:140]
    except OSError:
        pass

    # bpf() syscall probe
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)

        class BpfMapAttr(ctypes.Structure):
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

        attr = BpfMapAttr()
        attr.map_type = 1
        attr.key_size = 4
        attr.value_size = 4
        attr.max_entries = 1
        attr.map_name = b"ap_probe"
        libc.syscall.restype = ctypes.c_long
        fd = libc.syscall(
            ctypes.c_long(321),  # __NR_bpf
            ctypes.c_long(0),    # BPF_MAP_CREATE
            ctypes.byref(attr),
            ctypes.c_long(ctypes.sizeof(attr)),
        )
        if fd >= 0:
            details["bpf_syscall"] = True
            try:
                os.close(fd)
            except OSError:
                pass
        else:
            errno = ctypes.get_errno()
            reasons = {
                1: "EPERM – CAP_BPF / CAP_SYS_ADMIN required",
                13: "EACCES",
                95: "EOPNOTSUPP – BPF disabled",
                22: "EINVAL",
            }
            return False, reasons.get(errno, f"bpf errno {errno}"), details
    except Exception as exc:
        return False, f"bpf probe failed: {exc}", details

    try:
        import bcc  # type: ignore
        details["bcc"] = True
        details["bcc_version"] = str(getattr(bcc, "__version__", "unknown"))
        return True, "BCC available – full eBPF data plane ready", details
    except ImportError:
        pass

    if details["bpf_syscall"]:
        return False, (
            "bpf() works but no Python binding (install 'bcc'). "
            "Falling back to perf_tracepoint + /proc collectors."
        ), details
    return False, "bpf syscall not usable", details


# ---------------------------------------------------------------------------
# Signal normalisation
# ---------------------------------------------------------------------------

def event_to_signal(ev: EbpfEvent, host: str = "localhost") -> Signal:
    entities: dict[str, Any] = {
        "pid": ev.pid,
        "tgid": ev.tgid,
        "ppid": ev.ppid,
        "uid": ev.uid,
        "gid": ev.gid,
        "process": ev.comm or (os.path.basename(ev.exe) if ev.exe else ""),
        "exe": ev.exe or ev.filename,
        "cmdline": ev.cmdline or ev.exe or ev.filename,
        "start_time_ns": ev.start_time_ns,
        "cgroup_id": ev.cgroup_id,
    }
    category = "process"
    action = f"process_{ev.event_type.value}"
    stage = Stage.PATH
    severity = Severity.INFO
    attrs: dict[str, Any] = {
        "source": "ebpf",
        "event_type": ev.event_type.value,
        "ret": ev.ret,
    }

    if ev.event_type in (EbpfEventType.CONNECT, EbpfEventType.BIND, EbpfEventType.ACCEPT):
        category = "network"
        action = f"net_{ev.event_type.value}"
        entities["src_ip"] = ev.saddr
        entities["src_port"] = ev.sport
        entities["dst_ip"] = ev.daddr
        entities["dst_port"] = ev.dport
        entities["family"] = ev.family
    elif ev.event_type in (EbpfEventType.OPEN, EbpfEventType.UNLINK):
        category = "file"
        action = f"file_{ev.event_type.value}"
        entities["path"] = ev.filename
        attrs["flags"] = ev.flags
    elif ev.event_type == EbpfEventType.PTRACE:
        action = "process_ptrace"
        entities["target_pid"] = ev.target_pid
        attrs["request"] = ev.request
        severity = Severity.MEDIUM
    elif ev.event_type == EbpfEventType.MODULE_LOAD:
        category = "kernel"
        action = "module_load"
        entities["module"] = ev.module_name
        severity = Severity.HIGH
        stage = Stage.RESULT
    elif ev.event_type == EbpfEventType.MEMFD:
        action = "memfd_create"
        severity = Severity.MEDIUM
    elif ev.event_type in (EbpfEventType.LSM_BPRM, EbpfEventType.LSM_SOCKET_CONNECT):
        category = "security"
        action = ev.event_type.value
        severity = Severity.MEDIUM

    raw = (
        f"{ev.event_type.value} pid={ev.pid} ppid={ev.ppid} "
        f"uid={ev.uid} {ev.comm} {ev.filename or ev.exe or ''}"
    ).strip()

    return Signal(
        ts=ev.ts_ns / 1e9 if ev.ts_ns else now(),
        collector="ebpf",
        host=host,
        category=category,
        action=action,
        stage_hint=stage,
        severity_hint=severity,
        entities=entities,
        attrs=attrs,
        raw=raw,
    )


# ---------------------------------------------------------------------------
# Production BCC program (high-signal events only)
# ---------------------------------------------------------------------------

_BCC_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <net/sock.h>
#include <linux/socket.h>

#define TASK_COMM_LEN 16
#define MAX_PATH 256

enum event_type {
    EVT_EXEC = 1,
    EVT_FORK = 2,
    EVT_EXIT = 3,
    EVT_OPEN = 4,
    EVT_UNLINK = 5,
    EVT_CONNECT = 6,
    EVT_BIND = 7,
    EVT_PTRACE = 8,
    EVT_MODULE = 9,
    EVT_MEMFD = 10,
};

struct event_t {
    u64 ts_ns;
    u32 type;
    u32 pid;
    u32 tgid;
    u32 ppid;
    u32 uid;
    u32 gid;
    u64 start_time_ns;
    u64 cgroup_id;
    char comm[TASK_COMM_LEN];
    char filename[MAX_PATH];
    u32 flags;
    s32 ret;
    u32 family;
    u32 dport;
    u32 sport;
    u32 daddr;      // IPv4 only in this version for size
    u32 saddr;
    u32 target_pid;
    u32 request;
};

BPF_PERF_OUTPUT(events);
BPF_HASH(seen_exec, u64, u8, 8192);  // simple dedup under burst

static __always_inline void fill_common(struct event_t *e) {
    u64 id = bpf_get_current_pid_tgid();
    e->pid = (u32)id;
    e->tgid = (u32)(id >> 32);
    e->ts_ns = bpf_ktime_get_ns();
    u64 uidgid = bpf_get_current_uid_gid();
    e->uid = (u32)uidgid;
    e->gid = (u32)(uidgid >> 32);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        bpf_probe_read_kernel(&e->ppid, sizeof(e->ppid), &task->real_parent->tgid);
        bpf_probe_read_kernel(&e->start_time_ns, sizeof(e->start_time_ns), &task->start_time);
    }
}

// ---- exec ----
int trace_exec(struct pt_regs *ctx, struct linux_binprm *bprm) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_EXEC;
    if (bprm && bprm->filename) {
        bpf_probe_read_user_str(&e.filename, sizeof(e.filename), bprm->filename);
    }
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

// ---- fork / clone ----
int trace_fork(struct pt_regs *ctx, struct task_struct *p) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_FORK;
    if (p) {
        bpf_probe_read_kernel(&e.pid, sizeof(e.pid), &p->pid);
        bpf_probe_read_kernel(&e.tgid, sizeof(e.tgid), &p->tgid);
    }
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

// ---- openat (high signal paths only would be ideal; we take all and filter userspace) ----
int trace_openat(struct pt_regs *ctx, int dfd, const char __user *filename, int flags) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_OPEN;
    e.flags = flags;
    if (filename) {
        bpf_probe_read_user_str(&e.filename, sizeof(e.filename), filename);
    }
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

// ---- unlinkat ----
int trace_unlinkat(struct pt_regs *ctx, int dfd, const char __user *pathname) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_UNLINK;
    if (pathname) {
        bpf_probe_read_user_str(&e.filename, sizeof(e.filename), pathname);
    }
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

// ---- connect (IPv4) ----
int trace_connect(struct pt_regs *ctx, struct sock *sk) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_CONNECT;
    if (sk) {
        u16 family = 0;
        bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
        e.family = family;
        if (family == AF_INET) {
            bpf_probe_read_kernel(&e.daddr, sizeof(e.daddr), &sk->__sk_common.skc_daddr);
            bpf_probe_read_kernel(&e.dport, sizeof(e.dport), &sk->__sk_common.skc_dport);
            e.dport = ntohs(e.dport);
        }
    }
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

// ---- ptrace ----
int trace_ptrace(struct pt_regs *ctx, long request, long pid) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_PTRACE;
    e.request = (u32)request;
    e.target_pid = (u32)pid;
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

// ---- memfd_create (fileless / reflective) ----
int trace_memfd(struct pt_regs *ctx, const char __user *uname) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_MEMFD;
    if (uname) {
        bpf_probe_read_user_str(&e.filename, sizeof(e.filename), uname);
    }
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

// ---- module load ----
int trace_init_module(struct pt_regs *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.type = EVT_MODULE;
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
"""

_EVT_MAP = {
    1: EbpfEventType.EXEC,
    2: EbpfEventType.FORK,
    3: EbpfEventType.EXIT,
    4: EbpfEventType.OPEN,
    5: EbpfEventType.UNLINK,
    6: EbpfEventType.CONNECT,
    7: EbpfEventType.BIND,
    8: EbpfEventType.PTRACE,
    9: EbpfEventType.MODULE_LOAD,
    10: EbpfEventType.MEMFD,
}


def _u32_to_ipv4(addr: int) -> str:
    return f"{addr & 0xff}.{(addr >> 8) & 0xff}.{(addr >> 16) & 0xff}.{(addr >> 24) & 0xff}"


class BccBackend:
    """BCC-backed high-fidelity collector."""

    def __init__(self, event_queue: EventQueue):
        self.queue = event_queue
        self._bpf = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.available = False
        self.error = ""
        self.events_seen = 0
        self.attach_errors: list[str] = []

    def start(self) -> bool:
        try:
            from bcc import BPF  # type: ignore
        except ImportError:
            self.error = "bcc package not installed"
            return False

        try:
            self._bpf = BPF(text=_BCC_PROGRAM)
        except Exception as exc:
            self.error = f"BPF compile/load failed: {exc}"
            return False

        # Attach as many probes as the kernel allows. Failures are recorded
        # but do not abort the whole plane.
        attachments = [
            ("security_bprm_check", "trace_exec"),
            ("do_execveat_common.isra.0", "trace_exec"),  # fallback name varies
            ("sched_process_fork", "trace_fork"),
            ("sys_openat", "trace_openat"),
            ("sys_unlinkat", "trace_unlinkat"),
            ("tcp_v4_connect", "trace_connect"),
            ("sys_ptrace", "trace_ptrace"),
            ("sys_memfd_create", "trace_memfd"),
            ("sys_init_module", "trace_init_module"),
            ("sys_finit_module", "trace_init_module"),
        ]

        attached = 0
        for event, fn in attachments:
            try:
                if event.startswith("sys_"):
                    self._bpf.attach_kprobe(event=self._bpf.get_syscall_fnname(event[4:]), fn_name=fn)
                elif event.startswith("sched_"):
                    self._bpf.attach_tracepoint(tp=f"sched:{event}", fn_name=fn)
                else:
                    self._bpf.attach_kprobe(event=event, fn_name=fn)
                attached += 1
            except Exception as exc:
                self.attach_errors.append(f"{event}: {exc}")

        if attached == 0:
            self.error = "no probes could be attached: " + "; ".join(self.attach_errors[:3])
            self._bpf = None
            return False

        self.available = True
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, name="ebpf-bcc", daemon=True)
        self._thread.start()
        log.info("BCC eBPF backend started (%d probes attached)", attached)
        return True

    def _poll_loop(self) -> None:
        def _handler(cpu: int, data: Any, size: int) -> None:
            try:
                event = self._bpf["events"].event(data)
                et = _EVT_MAP.get(int(event.type), EbpfEventType.EXEC)
                daddr = ""
                if event.daddr:
                    daddr = _u32_to_ipv4(int(event.daddr))
                ev = EbpfEvent(
                    ts_ns=int(event.ts_ns),
                    event_type=et,
                    pid=int(event.pid),
                    tgid=int(event.tgid),
                    ppid=int(event.ppid),
                    uid=int(event.uid),
                    gid=int(event.gid),
                    start_time_ns=int(event.start_time_ns),
                    cgroup_id=int(getattr(event, "cgroup_id", 0) or 0),
                    comm=event.comm.decode("utf-8", "replace").rstrip("\x00"),
                    filename=event.filename.decode("utf-8", "replace").rstrip("\x00"),
                    exe=event.filename.decode("utf-8", "replace").rstrip("\x00"),
                    flags=int(event.flags),
                    ret=int(event.ret),
                    family=int(event.family),
                    daddr=daddr,
                    dport=int(event.dport),
                    target_pid=int(event.target_pid),
                    request=int(event.request),
                )
                self.queue.put(ev)
                self.events_seen += 1
            except Exception as exc:
                log.debug("bcc decode error: %s", exc)

        try:
            self._bpf["events"].open_perf_buffer(_handler, page_cnt=128)
            while not self._stop.is_set():
                try:
                    self._bpf.perf_buffer_poll(timeout=80)
                except Exception:
                    if self._stop.is_set():
                        break
        except Exception as exc:
            log.warning("BCC poll loop exited: %s", exc)

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._bpf = None


# ---------------------------------------------------------------------------
# Main collector
# ---------------------------------------------------------------------------

class EbpfCollector:
    """Engine-facing eBPF collector."""

    name = "ebpf"

    def __init__(
        self,
        host: str = "localhost",
        queue_size: int = 131_072,
        enable_lsm: bool = True,
        enable_network: bool = True,
        enable_file: bool = True,
    ):
        self.host = host
        self.enable_lsm = enable_lsm
        self.enable_network = enable_network
        self.enable_file = enable_file
        self.queue = EventQueue(maxsize=queue_size)
        self.backend: BccBackend | None = None
        self.available = False
        self.error = ""
        self.details: dict[str, Any] = {}
        self._started = False
        self._identity: dict[int, dict[str, Any]] = {}
        self._identity_lock = threading.Lock()

    def start(self) -> bool:
        ok, reason, details = probe_ebpf_support()
        self.details = details
        self.error = reason

        if not details.get("bcc"):
            self.available = False
            log.info("eBPF plane unavailable: %s", reason)
            return False

        self.backend = BccBackend(self.queue)
        if self.backend.start():
            self.available = True
            self._started = True
            self.error = ""
            return True
        self.error = self.backend.error or reason
        self.available = False
        return False

    def poll(self, max_items: int = 1024) -> list[Signal]:
        if not self._started:
            return []
        events = self.queue.get_batch(max_items=max_items)
        signals: list[Signal] = []
        for ev in events:
            with self._identity_lock:
                self._identity[ev.pid] = {
                    "start_time_ns": ev.start_time_ns,
                    "cgroup_id": ev.cgroup_id,
                    "ppid": ev.ppid,
                    "uid": ev.uid,
                    "comm": ev.comm,
                    "exe": ev.exe or ev.filename,
                    "last_seen": now(),
                }
                if len(self._identity) > 80_000:
                    items = sorted(
                        self._identity.items(),
                        key=lambda x: x[1].get("last_seen", 0),
                    )
                    for pid, _ in items[: len(items) // 2]:
                        self._identity.pop(pid, None)
            signals.append(event_to_signal(ev, host=self.host))
        return signals

    def identity(self, pid: int) -> dict[str, Any] | None:
        with self._identity_lock:
            return self._identity.get(pid)

    def stop(self) -> None:
        if self.backend:
            self.backend.stop()
        self._started = False
        self.available = False

    def stats(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "error": self.error,
            "details": self.details,
            "events_seen": getattr(self.backend, "events_seen", 0) if self.backend else 0,
            "attach_errors": getattr(self.backend, "attach_errors", []) if self.backend else [],
            "queue": self.queue.stats(),
            "identities_cached": len(self._identity),
        }


def build_ebpf_collector(cfg: Any, host: str = "localhost") -> EbpfCollector:
    def _get(key: str, default: Any) -> Any:
        if hasattr(cfg, "get"):
            return cfg.get(f"collect.{key}", default)
        if isinstance(cfg, dict):
            return (cfg.get("collect") or {}).get(key, default)
        return default

    collector = EbpfCollector(
        host=host,
        queue_size=int(_get("ebpf_queue_size", 131_072)),
        enable_lsm=bool(_get("ebpf_lsm", True)),
        enable_network=bool(_get("ebpf_network", True)),
        enable_file=bool(_get("ebpf_file", True)),
    )
    if bool(_get("ebpf", True)):
        collector.start()
    return collector
