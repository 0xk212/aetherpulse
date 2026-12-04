"""Collectors - the observation layer.

Everything here is *sampled* rather than tapped:

* Network state comes from ``/proc/net/tcp*`` and ``/proc/net/udp*`` inside
  the target's own namespace. No pcap, no eBPF, no kernel module.
* Logs are tailed incrementally with rotation awareness.
* Processes are discovered by walking ``/proc`` and keying on ``starttime``
  so PID reuse never produces a false "new process".

The result is a monitoring footprint of a few percent of one CPU core.
"""

from __future__ import annotations

import os
import re
import select
import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Flow, Severity, Signal, Stage, now
from .procscan import PF_KTHREAD

# --------------------------------------------------------------------------
# /proc/net parsing
# --------------------------------------------------------------------------
TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}


def decode_hex_addr(value: str, ipv6: bool) -> tuple[str, int]:
    """Decode a ``/proc/net`` hex address into (ip, port)."""
    hex_addr, _, hex_port = value.partition(":")
    port = int(hex_port, 16)
    if not ipv6:
        packed = struct.pack("<I", int(hex_addr, 16))
        return socket.inet_ntop(socket.AF_INET, packed), port
    words = [hex_addr[i:i + 8] for i in range(0, 32, 8)]
    packed = b"".join(struct.pack("<I", int(w, 16)) for w in words)
    return socket.inet_ntop(socket.AF_INET6, packed), port


def is_loopback(ip: str) -> bool:
    try:
        return ip.startswith("127.") or ip in {"::1", "0:0:0:0:0:0:0:1"}
    except Exception:  # pragma: no cover - defensive
        return False


def parse_proc_net_file(path: Path, proto: str) -> list[dict[str, Any]]:
    """Parse one ``/proc/net`` table into raw socket rows."""
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r", errors="replace") as handle:
            next(handle, None)  # skip header
            for line in handle:
                parts = line.split()
                if len(parts) < 10:
                    continue
                try:
                    local_ip, local_port = decode_hex_addr(parts[1], proto.endswith("6"))
                    remote_ip, remote_port = decode_hex_addr(parts[2], proto.endswith("6"))
                    state = TCP_STATES.get(parts[3].upper(), parts[3].upper())
                    uid = int(parts[7])
                    inode = int(parts[9])
                except (ValueError, OSError, IndexError):
                    continue
                rows.append({
                    "proto": proto,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "state": state,
                    "uid": uid,
                    "inode": inode,
                })
    except OSError:
        return rows
    return rows


def iter_socket_rows(net_root: Path) -> Iterator[dict[str, Any]]:
    """Yield socket rows for tcp/tcp6/udp/udp6 under ``net_root``."""
    for name, proto in (
        ("tcp", "tcp"), ("tcp6", "tcp6"),
        ("udp", "udp"), ("udp6", "udp6"),
    ):
        path = net_root / name
        if path.exists():
            yield from parse_proc_net_file(path, proto)


# --------------------------------------------------------------------------
# socket -> process mapping
# --------------------------------------------------------------------------
class ProcessIndex:
    """Maps socket inodes to owning processes.

    Building this requires walking ``/proc/<pid>/fd``, which is the most
    expensive thing the engine does, so it is refreshed on a slow interval
    and only for processes the caller cares about.
    """

    def __init__(self, proc_root: Path = Path("/proc")) -> None:
        self.proc_root = proc_root
        self._inode_map: dict[int, tuple[int, str]] = {}
        self._pid_meta: dict[int, dict[str, Any]] = {}
        self._records: dict[int, Any] = {}
        self._last_refresh = 0.0
        self.refresh_interval = 30.0

    # -- process metadata --------------------------------------------------
    def set_records(self, records: dict[int, Any]) -> None:
        """Share the process table collected by the shared scanner.

        The scanner reads ``/proc/<pid>/stat`` for every process anyway,
        so the index reuses that work instead of walking ``/proc`` a
        second time. The dictionary is shared, not copied: copying it
        every cycle would cost more than the resolution it saves.
        """
        self._records = records

    def update_from_records(self, records: dict[int, Any]) -> None:
        """Adopt the process table already collected by the shared scanner."""
        self.set_records(records)
        self._pid_meta = {}

    def _meta_for(self, pid: int) -> dict[str, Any]:
        """The metadata of one process, from the shared records."""
        record = self._records.get(pid)
        if record is None:
            return self._pid_meta.get(pid, {})
        return {
            "comm": getattr(record, "comm", ""),
            "starttime": getattr(record, "starttime", 0),
            "uid": getattr(record, "uid", -1),
            "cmdline": getattr(record, "cmdline", ""),
            "kernel_thread": getattr(record, "kernel_thread", False),
        }

    def refresh_processes(self) -> None:
        """Refresh the PID table.

        One ``stat`` read per PID is needed to learn the process name and
        its start time; the command line is only read for the processes
        that actually own a socket, because reading it for every process
        would double the cost of the whole sweep.
        """
        meta: dict[int, dict[str, Any]] = {}
        root = str(self.proc_root)
        try:
            with os.scandir(self.proc_root) as entries:
                for entry in entries:
                    name = entry.name
                    if not name.isdigit():
                        continue
                    pid = int(name)
                    try:
                        fd = os.open(f"{root}/{name}/stat",
                                     os.O_RDONLY | os.O_CLOEXEC)
                    except OSError:
                        continue
                    try:
                        raw = os.read(fd, 4096)
                    except OSError:
                        raw = b""
                    finally:
                        os.close(fd)
                    # comm can contain spaces and parentheses - split on the last ')'
                    close = raw.rfind(b")")
                    if close < 0:
                        continue
                    comm = raw[raw.find(b"(") + 1:close].decode(errors="replace")
                    fields = raw[close + 2:].split()
                    if len(fields) < 20:
                        continue
                    starttime = int(fields[19])
                    try:
                        flags = int(fields[6])
                    except (ValueError, IndexError):
                        flags = 0
                    try:
                        uid = entry.stat().st_uid
                    except OSError:
                        uid = -1
                    meta[pid] = {
                        "comm": comm,
                        "starttime": starttime,
                        "uid": uid,
                        "cmdline": "",
                        "kernel_thread": bool(flags & PF_KTHREAD),
                    }
        except OSError:
            return
        self._pid_meta = meta

    def _cmdline_for(self, pid: int) -> str:
        """Read one process' command line (used only for socket owners)."""
        path = f"{self.proc_root}/{pid}/cmdline"
        try:
            with open(path, "rb") as handle:
                raw = handle.read(1024)
        except OSError:
            return ""
        return raw.replace(b"\x00", b" ").strip().decode(errors="replace")[:256]

    def processes(self) -> dict[int, dict[str, Any]]:
        if self._records:
            return {pid: self._meta_for(pid) for pid in self._records}
        return self._pid_meta

    def process_info(self, pid: int) -> dict[str, Any] | None:
        if self._records:
            return self._meta_for(pid) or None
        return self._pid_meta.get(pid)

    def new_processes(self, seen: set[tuple[int, int]]) -> list[tuple[int, dict[str, Any]]]:
        """Return processes not present in ``seen`` (keyed by pid,starttime)."""
        fresh = []
        for pid, meta in self._pid_meta.items():
            key = (pid, meta["starttime"])
            if key not in seen:
                fresh.append((pid, meta))
        return fresh

    # -- inode resolution --------------------------------------------------
    def resolve_inodes(self, inodes: set[int]) -> dict[int, tuple[int, str]]:
        """Resolve the given socket inodes to (pid, comm).

        Walking ``/proc/<pid>/fd`` is expensive, so the sweep is done
        once and *every* socket inode found is remembered - not just the
        ones that were asked for. A second call for a different socket is
        therefore usually free.
        """
        if not inodes:
            return {}
        wanted = {i for i in inodes if i and i not in self._inode_map}
        if wanted:
            root = str(self.proc_root)
            if self._records:
                # The shared scanner already knows every process; take a
                # snapshot so the table cannot change mid-iteration.
                pids = [(pid, getattr(rec, "comm", ""))
                        for pid, rec in list(self._records.items())]
            else:
                pids = [(pid, meta.get("comm", ""))
                        for pid, meta in self._pid_meta.items()]
            for pid, comm in pids:
                fd_dir = f"{root}/{pid}/fd"
                try:
                    handle = os.scandir(fd_dir)
                except OSError:
                    continue
                with handle:
                    for entry in handle:
                        try:
                            link = os.readlink(entry.path)
                        except OSError:
                            continue
                        if not link.startswith("socket:["):
                            continue
                        try:
                            inode = int(link[8:-1])
                        except ValueError:
                            continue
                        # Remember every socket inode we see: the next
                        # lookup will not have to walk the tree again.
                        self._inode_map.setdefault(inode, (pid, comm))
                        wanted.discard(inode)
                if not wanted:
                    break
        result = {}
        for inode in inodes:
            owner = self._inode_map.get(inode)
            if owner is None:
                continue
            result[inode] = owner
        return result


# --------------------------------------------------------------------------
# network collector
# --------------------------------------------------------------------------
@dataclass(slots=True)
class NetSnapshot:
    ts: float
    rows: dict[tuple, dict[str, Any]] = field(default_factory=dict)

    def key(self, row: dict[str, Any]) -> tuple:
        return (row["proto"], row["local_ip"], row["local_port"],
                row["remote_ip"], row["remote_port"], row["inode"])


def flow_key(row: dict[str, Any]) -> tuple:
    """Identity of a socket row (inode keeps recycled sockets distinct)."""
    return (row["proto"], row["local_ip"], row["local_port"],
            row["remote_ip"], row["remote_port"], row["inode"])


class NetCollector:
    """Samples the target namespace's socket tables and emits new-flow signals."""

    name = "net"

    def __init__(self, net_root: Path, host: str, *, ignore_loopback: bool = True,
                 process_index: ProcessIndex | None = None,
                 emit_closes: bool = True) -> None:
        self.net_root = net_root
        self.host = host
        self.ignore_loopback = ignore_loopback
        self.process_index = process_index
        self.emit_closes = emit_closes
        self._previous: dict[tuple, dict[str, Any]] = {}
        self._last_inode_refresh = 0.0
        self._primed = False

    def _to_flow(self, row: dict[str, Any], ts: float,
                 resolved: dict[int, tuple[int, str]] | None = None) -> Flow:
        pid, comm = (None, "")
        if self.process_index:
            if resolved is not None:
                pid, comm = resolved.get(row["inode"], (None, ""))
            else:
                owner = self.process_index.resolve_inodes({row["inode"]})
                pid, comm = owner.get(row["inode"], (None, ""))
        return Flow(
            ts=ts, proto=row["proto"], local_ip=row["local_ip"], local_port=row["local_port"],
            remote_ip=row["remote_ip"], remote_port=row["remote_port"], state=row["state"],
            inode=row["inode"], uid=row["uid"], pid=pid, process=comm, host=self.host,
        )

    def sample(self) -> tuple[list[Signal], list[Flow]]:
        """Take one sample; return new signals and all observed flows.

        The very first sample only establishes a baseline. Existing sockets
        are *not* reported as new connections - otherwise every restart would
        manufacture a burst of fake connections and trigger false positives.
        """
        ts = now()
        rows: dict[tuple, dict[str, Any]] = {}
        for row in iter_socket_rows(self.net_root):
            if row["state"] == "LISTEN":
                continue
            if self.ignore_loopback and (is_loopback(row["local_ip"]) or is_loopback(row["remote_ip"])):
                continue
            rows[flow_key(row)] = row

        previous = self._previous
        self._previous = rows

        if not self._primed:
            # Baseline: remember what is already connected and stay quiet.
            self._primed = True
            return [], [self._to_flow(row, ts) for row in rows.values()]

        new_rows = [r for k, r in rows.items() if k not in previous]
        closed_rows = [r for k, r in previous.items() if k not in rows]

        # Resolve owning processes for the new sockets only - this is the
        # expensive operation, so it is scoped to what actually changed.
        resolved: dict[int, tuple[int, str]] = {}
        if self.process_index and new_rows:
            inodes = {r["inode"] for r in new_rows if r["inode"]}
            resolved = self.process_index.resolve_inodes(inodes)

        signals: list[Signal] = []
        flows: list[Flow] = []
        for row in rows.values():
            flows.append(self._to_flow(row, ts, resolved))

        for row in new_rows:
            pid, comm = resolved.get(row["inode"], (None, ""))
            entities = {
                "src_ip": row["local_ip"], "src_port": row["local_port"],
                "dst_ip": row["remote_ip"], "dst_port": row["remote_port"],
                "proto": row["proto"], "state": row["state"],
                "pid": pid, "process": comm, "uid": row["uid"], "inode": row["inode"],
            }
            signals.append(Signal(
                ts=ts, collector=self.name, host=self.host,
                category="network", action="flow_new",
                stage_hint=Stage.PATH,
                severity_hint=Severity.INFO,
                entities=entities,
                attrs={"dwell_ms": 0},
                raw=f"{row['proto']} {row['local_ip']}:{row['local_port']} -> "
                    f"{row['remote_ip']}:{row['remote_port']} [{row['state']}]",
            ))

        if self.emit_closes:
            for row in closed_rows:
                signals.append(Signal(
                    ts=ts, collector=self.name, host=self.host,
                    category="network", action="flow_closed",
                    entities={
                        "src_ip": row["local_ip"], "src_port": row["local_port"],
                        "dst_ip": row["remote_ip"], "dst_port": row["remote_port"],
                        "proto": row["proto"], "state": row["state"], "inode": row["inode"],
                    },
                    raw=f"{row['proto']} {row['local_ip']}:{row['local_port']} -> "
                        f"{row['remote_ip']}:{row['remote_port']} closed",
                ))
        return signals, flows


# --------------------------------------------------------------------------
# log collectors
# --------------------------------------------------------------------------
AUTH_PATTERNS = [
    (re.compile(r"Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)", re.I), "auth_fail"),
    (re.compile(r"authentication failure.*?ruser=(\S*)\s+rhost=([0-9a-fA-F:.]+)", re.I), "auth_fail"),
    (re.compile(r"FAILED LOGIN\s+\d+\s+FROM\s+([0-9a-fA-F:.]+)", re.I), "auth_fail"),
    (re.compile(r"Accepted (?:password|publickey) for (\S+) from ([0-9a-fA-F:.]+)", re.I), "auth_success"),
    (re.compile(r"session opened for user (\S+)", re.I), "session_open"),
    (re.compile(r"sudo:\s+(\S+)\s*:.*(authentication failure|incorrect password)", re.I), "sudo_fail"),
    (re.compile(r"Invalid user (\S+) from ([0-9a-fA-F:.]+)", re.I), "auth_fail"),
]

SUSPICIOUS_COMMAND = re.compile(
    r"(?:\bcurl\b[^\n]*\|\s*(?:ba)?sh\b|\bwget\b[^\n]*\|\s*(?:ba)?sh\b|"
    r"\bbase64\s+-{1,2}d\b|\bnc\b\s+-{1,2}[el]\b|/dev/tcp/|"
    r"\bchmod\s+[0-7]*7[0-7]{2}\b|\bhistory\s+-c\b|\brm\s+-rf\s+/)",
    re.I,
)


def classify_log_line(line: str) -> dict[str, Any] | None:
    """Extract structured hints from a raw log line."""
    for pattern, action in AUTH_PATTERNS:
        match = pattern.search(line)
        if match:
            groups = match.groups()
            entities: dict[str, Any] = {}
            if len(groups) == 2:
                entities["user"] = groups[0]
                entities["src_ip"] = groups[1]
            elif groups:
                entities["user"] = groups[0]
            return {"action": action, "entities": entities}
    if SUSPICIOUS_COMMAND.search(line):
        return {"action": "suspicious_command", "entities": {}}
    return None


class FileLogCollector:
    """Tails log files with rotation and truncation handling."""

    name = "log.file"

    def __init__(self, paths: list[Path], host: str, *, max_lines: int = 500,
                 max_line_bytes: int = 4096) -> None:
        self.paths = paths
        self.host = host
        self.max_lines = max_lines
        self.max_line_bytes = max_line_bytes
        self._offsets: dict[Path, tuple[int, int]] = {}  # path -> (inode, offset)

    def poll(self) -> list[Signal]:
        signals: list[Signal] = []
        for path in self.paths:
            try:
                stat = path.stat()
            except OSError:
                continue
            inode = stat.st_ino
            prev = self._offsets.get(path)
            if prev is None:
                offset = max(0, stat.st_size - 65536)  # start near the tail
                self._offsets[path] = (inode, offset)
                prev = (inode, offset)
            prev_inode, offset = prev
            if prev_inode != inode or stat.st_size < offset:
                offset = 0  # rotated or truncated
            try:
                with path.open("rb") as handle:
                    handle.seek(offset)
                    data = handle.read(1 << 20)
            except OSError:
                continue
            if not data:
                self._offsets[path] = (inode, offset)
                continue
            consumed = offset
            lines = data.split(b"\n")
            lines.pop()  # drop the trailing partial line
            emitted = 0
            for raw in lines:
                consumed += len(raw) + 1
                if emitted >= self.max_lines:
                    break
                emitted += 1
                text = raw.decode(errors="replace").strip()
                if not text:
                    continue
                signals.append(self._make_signal(text, str(path)))
            self._offsets[path] = (inode, consumed)
        return signals

    def _make_signal(self, text: str, source: str) -> Signal:
        hint = classify_log_line(text) or {}
        action = hint.get("action", "log_line")
        entities: dict[str, Any] = {"source_file": source}
        entities.update(hint.get("entities", {}))
        severity = Severity.INFO
        stage = Stage.CONTEXT
        if action in {"auth_fail", "sudo_fail"}:
            severity = Severity.LOW
            stage = Stage.SOURCE
        elif action == "auth_success":
            severity = Severity.INFO
            stage = Stage.SOURCE
        elif action == "suspicious_command":
            severity = Severity.MEDIUM
            stage = Stage.PATH
        return Signal(
            ts=now(), collector=self.name, host=self.host,
            category="log", action=action,
            stage_hint=stage, severity_hint=severity,
            entities=entities,
            attrs={"source_file": source},
            raw=text[: self.max_line_bytes],
        )


class JournalCollector:
    """Reads the systemd journal via ``journalctl --follow``.

    Uses the journal's own cursor so no log parsing cost lands on us.
    """

    name = "log.journal"

    def __init__(self, host: str, *, units: list[str] | None = None,
                 max_line_bytes: int = 4096) -> None:
        self.host = host
        self.units = units or []
        self.max_line_bytes = max_line_bytes
        self._proc: Any = None
        self._cursor: str | None = None

    def start(self) -> bool:
        import subprocess
        cmd = ["journalctl", "--follow", "--output", "json", "--no-pager"]
        for unit in self.units:
            cmd += ["--unit", unit]
        try:
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
        except OSError:
            self._proc = None
            return False
        return True

    def poll(self) -> list[Signal]:
        """Drain pending journal lines without blocking the engine loop."""
        import json as _json
        if self._proc is None or self._proc.stdout is None:
            return []
        signals: list[Signal] = []
        # Non-blocking drain: a blocking readline() would stall the engine
        # whenever the journal is quiet.
        while True:
            ready, _, _ = select.select([self._proc.stdout], [], [], 0)
            if not ready:
                break
            line = self._proc.stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                record = _json.loads(line)
            except _json.JSONDecodeError:
                continue
            signal = self._signal_for(record)
            if signal is not None:
                signals.append(signal)
        return signals

    def _signal_for(self, record: dict[str, Any]) -> Signal | None:
        import json as _json  # noqa: F401  (kept for type clarity)
        message = str(record.get("MESSAGE", ""))
        if not message:
            return None
        hint = classify_log_line(message) or {}
        entities: dict[str, Any] = {}
        entities.update(hint.get("entities", {}))
        if record.get("_PID"):
            entities["pid"] = int(record["_PID"])
        if record.get("_SYSTEMD_UNIT"):
            entities["unit"] = record["_SYSTEMD_UNIT"]
        if record.get("_UID"):
            entities["uid"] = int(record["_UID"])
        action = hint.get("action", "log_line")
        severity = Severity.INFO
        stage = Stage.CONTEXT
        if action in {"auth_fail", "sudo_fail"}:
            severity, stage = Severity.LOW, Stage.SOURCE
        elif action == "auth_success":
            stage = Stage.SOURCE
        elif action == "suspicious_command":
            severity, stage = Severity.MEDIUM, Stage.PATH
        return Signal(
            ts=now(), collector=self.name, host=self.host,
            category="log", action=action,
            stage_hint=stage, severity_hint=severity,
            entities=entities,
            attrs={"unit": record.get("_SYSTEMD_UNIT", "")},
            raw=message[: self.max_line_bytes],
        )

    def stop(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            # The pipe is a file descriptor of this process: leaving it
            # open would leak one every time the journal is restarted.
            try:
                if self._proc.stdout is not None:
                    self._proc.stdout.close()
            except Exception:
                pass
            self._proc = None


# --------------------------------------------------------------------------
# process collector
# --------------------------------------------------------------------------
class ProcessCollector:
    """Detects newly started processes (exec-like events)."""

    name = "proc"

    def __init__(self, host: str, process_index: ProcessIndex,
                 *, ignore: set[str] | None = None) -> None:
        self.host = host
        self.index = process_index
        self.ignore = ignore or set()
        self._seen: set[tuple[int, int]] = set()
        self._primed = False

    def poll(self) -> list[Signal]:
        self.index.refresh_processes()
        fresh = self.index.new_processes(self._seen)
        now_ts = now()
        signals: list[Signal] = []
        for pid, meta in fresh:
            self._seen.add((pid, meta["starttime"]))
            comm = meta.get("comm", "")
            cmdline = meta.get("cmdline", "")
            if not self._primed:
                continue  # first cycle establishes the baseline
            if comm in self.ignore or (not cmdline and comm in {"", "?"}):
                continue
            signals.append(Signal(
                ts=now_ts, collector=self.name, host=self.host,
                category="process", action="process_start",
                stage_hint=Stage.PATH,
                entities={
                    "pid": pid, "process": comm, "uid": meta.get("uid"),
                    "src_ip": "", "cmdline": cmdline[:256],
                },
                attrs={"starttime": meta.get("starttime")},
                raw=f"{comm} ({pid}): {cmdline[:200]}",
            ))
        self._primed = True
        return signals
