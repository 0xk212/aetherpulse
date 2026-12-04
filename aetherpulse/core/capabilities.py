"""Capability probing - the engine adapts to what the host actually allows.

AetherPulse is designed to be useful without root and dramatically sharper
with it. Rather than hard-coding assumptions, every optional collector
declares its requirements and the engine enables it only when the running
process can actually support it.

Probed capabilities
-------------------
``packet_capture``  AF_PACKET raw sockets (needs CAP_NET_RAW)
``audit_netlink``   NETLINK_AUDIT exec events (needs CAP_AUDIT_CONTROL)
``proc_connector``  NETLINK_CONNECTOR process events (needs CAP_NET_ADMIN)
``ptrace``          process tracing (needs CAP_SYS_PTRACE)
``inotify``         file system event notifications (always available)
``bpf``             attaching a classic BPF filter to a socket
``cgroup_v2``       unified cgroup hierarchy
``namespace``       unprivileged user namespaces
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import socket
from dataclasses import dataclass, field
from typing import Any

# Linux capability bit numbers (include/uapi/linux/capability.h)
CAP_NET_RAW = 13
CAP_AUDIT_CONTROL = 30
CAP_NET_ADMIN = 12
CAP_SYS_PTRACE = 19
CAP_DAC_READ_SEARCH = 2
CAP_SYS_ADMIN = 21

CAP_NAMES = {
    CAP_NET_RAW: "CAP_NET_RAW",
    CAP_AUDIT_CONTROL: "CAP_AUDIT_CONTROL",
    CAP_NET_ADMIN: "CAP_NET_ADMIN",
    CAP_SYS_PTRACE: "CAP_SYS_PTRACE",
    CAP_DAC_READ_SEARCH: "CAP_DAC_READ_SEARCH",
    CAP_SYS_ADMIN: "CAP_SYS_ADMIN",
}


@dataclass(slots=True)
class Capabilities:
    """What this process is allowed to do."""

    euid: int = 0
    capabilities: set[int] = field(default_factory=set)
    packet_capture: bool = False
    audit_netlink: bool = False
    proc_connector: bool = False
    ptrace: bool = False
    inotify: bool = True
    bpf: bool = False
    cgroup_v2: bool = False
    user_namespaces: bool = False
    net_admin: bool = False
    raw_socket_error: str = ""
    kernel_events: bool = False
    ebpf: bool = False
    kernel_events_error: str = ""
    ebpf_error: str = ""

    @property
    def is_privileged(self) -> bool:
        return self.euid == 0

    def tier(self) -> str:
        """Named observation tier, used in reports and to pick collectors.

        full        – eBPF or kernel tracepoints + packet capture (EDR-grade)
        enhanced    – kernel events or audit/netlink without full packet path
        privileged  – root/caps but limited kernel telemetry
        unprivileged – best-effort /proc + logs only
        """
        if self.ebpf or (self.kernel_events and self.packet_capture):
            return "full"
        if self.packet_capture or self.audit_netlink or self.kernel_events:
            return "enhanced"
        if self.is_privileged:
            return "privileged"
        return "unprivileged"

    def to_dict(self) -> dict[str, Any]:
        return {
            "euid": self.euid,
            "tier": self.tier(),
            "capabilities": sorted(CAP_NAMES.get(c, f"CAP_{c}") for c in self.capabilities),
            "packet_capture": self.packet_capture,
            "audit_netlink": self.audit_netlink,
            "proc_connector": self.proc_connector,
            "ptrace": self.ptrace,
            "inotify": self.inotify,
            "bpf": self.bpf,
            "cgroup_v2": self.cgroup_v2,
            "user_namespaces": self.user_namespaces,
            "net_admin": self.net_admin,
            "raw_socket_error": self.raw_socket_error,
            "kernel_events": self.kernel_events,
            "ebpf": self.ebpf,
            "kernel_events_error": self.kernel_events_error,
            "ebpf_error": self.ebpf_error,
        }


def _read_effective_caps() -> set[int]:
    """Parse CapEff from /proc/self/status into a set of capability bits."""
    caps: set[int] = set()
    try:
        with open("/proc/self/status") as handle:
            for line in handle:
                if line.startswith("CapEff:"):
                    value = int(line.split()[1], 16)
                    for bit in range(64):
                        if value & (1 << bit):
                            caps.add(bit)
                    break
    except (OSError, ValueError):
        pass
    return caps


def _test_packet_capture() -> tuple[bool, str]:
    """Try to open an AF_PACKET socket - the real test for CAP_NET_RAW."""
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except PermissionError:
        return False, "CAP_NET_RAW required"
    except OSError as exc:
        return False, str(exc)
    try:
        sock.close()
    except OSError:
        pass
    return True, ""


def _test_proc_connector() -> bool:
    """NETLINK_CONNECTOR needs CAP_NET_ADMIN in modern kernels."""
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_CONNECTOR)
    except OSError:
        return False
    try:
        sock.bind((0, 1))  # CN_IDX_PROC
    except OSError:
        sock.close()
        return False
    sock.close()
    return True


# Linux socket option / protocol constants not exposed by the socket module.
SOL_NETLINK = 270
NETLINK_AUDIT = 9
NETLINK_CONNECTOR = 11
NETLINK_AUDIT_ENABLE = 4


def _test_audit_netlink() -> bool:
    """NETLINK_AUDIT is readable only with CAP_AUDIT_CONTROL."""
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
    except OSError:
        return False
    try:
        sock.bind((0, 0))
        sock.setsockopt(SOL_NETLINK, NETLINK_AUDIT_ENABLE, 1)
    except OSError:
        sock.close()
        return False
    sock.close()
    return True


def _test_ptrace() -> bool:
    """Check whether a child process can be traced."""
    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        return False
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
        pid = os.fork()
        if pid == 0:  # pragma: no cover - child process
            os._exit(0)
        result = libc.ptrace(0x4206, pid, 0, 0)  # PTRACE_SEIZE
        os.waitpid(pid, 0)
        return result == 0
    except Exception:
        return False


def _test_user_namespaces() -> bool:
    path = "/proc/sys/kernel/unprivileged_userns_clone"
    if os.path.exists(path):
        try:
            with open(path) as handle:
                if handle.read().strip() == "0":
                    return False
        except OSError:
            pass
    return True


def probe() -> Capabilities:
    """Probe the runtime environment for usable capabilities."""
    caps = Capabilities(euid=os.geteuid())
    caps.capabilities = _read_effective_caps()

    caps.packet_capture, caps.raw_socket_error = _test_packet_capture()
    caps.audit_netlink = _test_audit_netlink()
    caps.proc_connector = _test_proc_connector()
    caps.ptrace = _test_ptrace()
    caps.net_admin = CAP_NET_ADMIN in caps.capabilities
    caps.cgroup_v2 = os.path.exists("/sys/fs/cgroup/cgroup.controllers")
    caps.user_namespaces = _test_user_namespaces()

    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        fd = libc.inotify_init1(0)
        if fd >= 0:
            os.close(fd)
            caps.inotify = True
        else:
            caps.inotify = False
    except Exception:
        caps.inotify = os.path.exists("/proc/sys/fs/inotify")

    # A classic BPF filter can only be attached to a socket we own.
    caps.bpf = caps.packet_capture

    # The kernel event plane: perf tracepoints and eBPF.
    from ..collectors.kernel_events import bpf_capability, perf_paranoid

    caps.ebpf, caps.ebpf_error = bpf_capability()
    caps.kernel_events = perf_paranoid() <= 0
    if not caps.kernel_events:
        caps.kernel_events_error = (
            f"perf_event_paranoid={perf_paranoid()} (needs 0 or lower, "
            "or CAP_PERFMON)")
    return caps
