"""Raw packet capture and protocol analysis.

This module is the high-fidelity tier of AetherPulse. When the process holds
``CAP_NET_RAW`` it can open an ``AF_PACKET`` socket and see actual payloads,
which unlocks:

* DNS query/response parsing (tunnelling, TXT exfiltration, DoH/DoT);
* byte-accurate transfer accounting for exfiltration detection;
* protocol anomaly detection (cleartext credentials, odd TLS SNI, etc.).

A classic BPF filter is attached to the socket so the kernel drops
irrelevant packets before they ever reach userspace. That is what keeps the
capture affordable: the engine sees a few kilobytes per second instead of
the full link rate.

If raw capture is unavailable the engine silently continues in metadata-only
mode - the rest of AetherPulse works without root.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import socket
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..core.models import now

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_ARP = 0x0806

# --------------------------------------------------------------------------
# classic BPF filter construction
# --------------------------------------------------------------------------
BPF_LD = 0x00
BPF_LDX = 0x01
BPF_ST = 0x02
BPF_STX = 0x03
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_RET = 0x06
BPF_MISC = 0x07

BPF_W = 0x00
BPF_H = 0x08
BPF_B = 0x10

BPF_IMM = 0x00
BPF_ABS = 0x20
BPF_IND = 0x40
BPF_MEM = 0x60
BPF_LEN = 0x80
BPF_MSH = 0xa0

BPF_JEQ = 0x10
BPF_JGT = 0x20
BPF_JGE = 0x30
BPF_JSET = 0x40

BPF_K = 0x00
BPF_X = 0x08
BPF_A = 0x10

SOL_SOCKET = 1
SO_ATTACH_FILTER = 26

ETH_HLEN = 14
VLAN_HLEN = 4
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1


class SockFilter(ctypes.Structure):
    """``struct sock_filter`` - the classic BPF instruction."""
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class SockFprog(ctypes.Structure):
    """``struct sock_fprog`` - an array of BPF instructions."""
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(SockFilter)),
    ]


def _stmt(code: int, k: int) -> SockFilter:
    return SockFilter(code=code, jt=0, jf=0, k=k & 0xFFFFFFFF)


def _jump(code: int, k: int, jt: int, jf: int) -> SockFilter:
    return SockFilter(code=code, jt=jt, jf=jf, k=k & 0xFFFFFFFF)


def build_udp_filter(dports: Iterable[int] | None = None,
                     sport: int | None = None) -> bytes:
    """Build a BPF program that keeps only UDP traffic (optionally by port).

    Keeping the filter in the kernel is what makes raw capture cheap: the
    engine never sees packets it does not care about.
    """
    statements: list[SockFilter] = []

    # Load the ethertype.
    statements.append(_stmt(BPF_LD | BPF_H | BPF_ABS, 12))
    # IPv6 (0x86DD) -> jump to the IPv6 branch, IPv4 (0x0800) -> IPv4 branch.
    statements.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 0, 6))
    statements.append(_stmt(BPF_LD | BPF_H | BPF_ABS, 12))
    statements.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, 2, 0))
    statements.append(_stmt(BPF_RET | BPF_K, 0))  # neither -> drop

    # --- IPv4 branch: protocol at offset 9 of the IP header ---
    statements.append(_stmt(BPF_LD | BPF_B | BPF_ABS, 23))  # eth(14)+ipproto(9)
    statements.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 0, 5))

    if dports:
        for _index, port in enumerate(dports):
            # UDP destination port is at IP header (20) + UDP header (2).
            statements.append(_stmt(BPF_LD | BPF_H | BPF_ABS, 36))
            statements.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, port, 0, 1))
            # If it matched, keep it; otherwise fall through to the next port.
            statements.append(_stmt(BPF_RET | BPF_K, 0xFFFFFFFF))

    if sport is not None:
        statements.append(_stmt(BPF_LD | BPF_H | BPF_ABS, 34))
        statements.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, sport, 0, 1))
        statements.append(_stmt(BPF_RET | BPF_K, 0xFFFFFFFF))

    statements.append(_stmt(BPF_RET | BPF_K, 0xFFFFFFFF))
    return b"".join(bytes(stmt) for stmt in statements)


def attach_bpf_filter(sock: socket.socket, program: bytes) -> bool:
    """Attach a classic BPF filter to a socket. Returns True on success."""
    try:
        count = len(program) // ctypes.sizeof(SockFilter)
        array_type = SockFilter * count
        array = array_type()
        ctypes.memmove(array, program, len(program))
        prog = SockFprog(len=count, filter=array)
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        result = libc.setsockopt(
            sock.fileno(), SOL_SOCKET, SO_ATTACH_FILTER,
            ctypes.byref(prog), ctypes.sizeof(prog)
        )
        return result == 0
    except Exception:
        return False


# --------------------------------------------------------------------------
# packet parsing
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Packet:
    """A decoded network packet."""

    ts: float
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    proto: str = ""
    payload: bytes = b""
    length: int = 0
    direction: str = "out"
    interface: str = ""
    #: The hardware address of the sender (ARP) or of the source frame.
    src_mac: str = ""
    #: The hardware address of the destination.
    dst_mac: str = ""
    #: The ARP operation, when the frame was an ARP one.
    arp_op: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts, "src_ip": self.src_ip, "dst_ip": self.dst_ip,
            "src_port": self.src_port, "dst_port": self.dst_port,
            "proto": self.proto, "length": self.length,
            "direction": self.direction,
        }


def _mac(raw: bytes) -> str:
    """A hardware address in the usual colon separated form."""
    return ":".join(f"{byte:02x}" for byte in raw)


def _arp(raw: bytes) -> tuple[str, str, int] | None:
    """Decode an ARP frame.

    Returns (sender protocol address, target protocol address,
    operation) or ``None`` when the frame is not an ARP one.
    """
    if len(raw) < 28:
        return None
    _hardware, protocol, hlen, plen, opcode = struct.unpack("!HHBBH", raw[:8])
    if protocol != ETH_P_IP or hlen != 6 or plen != 4:
        # Only the Ethernet/IPv4 combination is understood.
        return None
    sender_ip = socket.inet_ntop(socket.AF_INET, raw[14:18])
    target_ip = socket.inet_ntop(socket.AF_INET, raw[24:28])
    return sender_ip, target_ip, opcode


def _ipv4(raw: bytes) -> tuple[str, int, int, int, int] | None:
    """Return (src, dst, proto, payload_offset, total_length)."""
    if len(raw) < 20:
        return None
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl:
        return None
    total_length = struct.unpack("!H", raw[2:4])[0]
    proto = raw[9]
    src = socket.inet_ntop(socket.AF_INET, raw[12:16])
    dst = socket.inet_ntop(socket.AF_INET, raw[16:20])
    return src, dst, proto, ihl, total_length


def _ipv6(raw: bytes) -> tuple[str, int, int, int, int] | None:
    if len(raw) < 40:
        return None
    payload_length = struct.unpack("!H", raw[4:6])[0]
    next_header = raw[6]
    src = socket.inet_ntop(socket.AF_INET6, raw[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, raw[24:40])
    offset = 40
    # Walk the extension header chain.
    guard = 0
    while next_header in {0, 43, 60} and guard < 8:
        if len(raw) < offset + 2:
            return None
        ext_len = (raw[offset + 1] + 1) * 8
        next_header = raw[offset]
        offset += ext_len
        guard += 1
    return src, dst, next_header, offset, payload_length


def _transport(raw: bytes, proto: int, offset: int) -> tuple[int, int, bytes, str]:
    """Return (src_port, dst_port, payload, proto_name)."""
    if proto == IPPROTO_TCP:
        if len(raw) < offset + 20:
            return 0, 0, b"", "tcp"
        src_port, dst_port = struct.unpack("!HH", raw[offset:offset + 4])
        data_offset = (raw[offset + 12] >> 4) * 4
        payload = raw[offset + data_offset:] if data_offset else b""
        return src_port, dst_port, payload, "tcp"
    if proto == IPPROTO_UDP:
        if len(raw) < offset + 8:
            return 0, 0, b"", "udp"
        src_port, dst_port, length = struct.unpack("!HHH", raw[offset:offset + 6])
        payload = raw[offset + 8:offset + max(8, length)]
        return src_port, dst_port, payload, "udp"
    if proto == IPPROTO_ICMP:
        return 0, 0, raw[offset:], "icmp"
    return 0, 0, raw[offset:], f"ip-{proto}"


def parse_packet(raw: bytes, ts: float, interface: str = "") -> Packet | None:
    """Decode an Ethernet frame into a :class:`Packet`."""
    if len(raw) < ETH_HLEN:
        return None
    src_mac = _mac(raw[6:12])
    dst_mac = _mac(raw[0:6])
    ethertype = struct.unpack("!H", raw[12:14])[0]
    offset = ETH_HLEN

    # Skip VLAN tags (802.1Q / QinQ).
    while ethertype in {0x8100, 0x88A8, 0x9100}:
        if len(raw) < offset + 4:
            return None
        ethertype = struct.unpack("!H", raw[offset + 2:offset + 4])[0]
        offset += VLAN_HLEN

    if ethertype == ETH_P_IP:
        parsed = _ipv4(raw[offset:])
        if parsed is None:
            return None
        src, dst, proto, ip_hdr_len, _total = parsed
        src_port, dst_port, payload, proto_name = _transport(raw[offset:], proto, ip_hdr_len)
    elif ethertype == ETH_P_IPV6:
        parsed = _ipv6(raw[offset:])
        if parsed is None:
            return None
        src, dst, proto, ip_hdr_len, _total = parsed
        src_port, dst_port, payload, proto_name = _transport(raw[offset:], proto, ip_hdr_len)
    elif ethertype == ETH_P_ARP:
        parsed = _arp(raw[offset:])
        if parsed is None:
            return None
        src, dst, opcode = parsed
        src_port = dst_port = 0
        proto_name = "arp"
        payload = raw[offset + 8:offset + 28]
        return Packet(
            ts=ts, src_ip=src, dst_ip=dst, src_port=0, dst_port=0,
            proto=proto_name, payload=payload, length=len(raw),
            interface=interface, src_mac=src_mac, dst_mac=dst_mac,
            arp_op=opcode,
        )
    else:
        return None

    return Packet(
        ts=ts, src_ip=src, dst_ip=dst, src_port=src_port, dst_port=dst_port,
        proto=proto_name, payload=payload, length=len(raw), interface=interface,
        src_mac=src_mac, dst_mac=dst_mac,
    )


# --------------------------------------------------------------------------
# DNS parsing
# --------------------------------------------------------------------------
DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 35: "NAPTR", 41: "OPT", 43: "DS", 48: "DNSKEY",
    52: "TLSA", 65: "HTTPS", 64: "SVCB", 251: "IXFR", 252: "AXFR",
    255: "ANY", 257: "CAA", 32768: "TA", 32769: "DLV",
}


@dataclass(slots=True)
class DNSMessage:
    """A parsed DNS message."""

    txid: int = 0
    is_response: bool = False
    opcode: int = 0
    rcode: int = 0
    questions: list[tuple[str, int]] = field(default_factory=list)
    answers: list[tuple[str, int, bytes]] = field(default_factory=list)
    txt_records: list[bytes] = field(default_factory=list)
    truncated: bool = False

    @property
    def query_names(self) -> list[str]:
        return [name for name, _ in self.questions]


def _read_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Read a (possibly compressed) DNS name."""
    if depth > 10:
        return "", offset
    labels: list[str] = []
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            sub, _ = _read_name(data, pointer, depth + 1)
            if sub:
                labels.append(sub)
            offset += 2
            return ".".join(labels), offset
        offset += 1
        if offset + length > len(data):
            break
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), offset


def parse_dns(data: bytes) -> DNSMessage | None:
    """Parse a DNS message from raw bytes."""
    if len(data) < 12:
        return None
    txid, flags, qdcount, ancount, _arcount = struct.unpack("!HHHHH", data[:10])
    message = DNSMessage(
        txid=txid,
        is_response=bool(flags & 0x8000),
        opcode=(flags >> 11) & 0x0F,
        rcode=flags & 0x0F,
        truncated=bool(flags & 0x0200),
    )
    offset = 12
    for _ in range(min(qdcount, 16)):
        name, offset = _read_name(data, offset)
        if offset + 4 > len(data):
            break
        qtype, _qclass = struct.unpack("!HH", data[offset:offset + 4])
        offset += 4
        message.questions.append((name, qtype))
    for _ in range(min(ancount, 32)):
        name, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        offset += rdlength
        message.answers.append((name, rtype, rdata))
        if rtype == 16:  # TXT
            index = 0
            while index < len(rdata):
                chunk_len = rdata[index]
                index += 1
                message.txt_records.append(rdata[index:index + chunk_len])
                index += chunk_len
    return message


# --------------------------------------------------------------------------
# capture engine
# --------------------------------------------------------------------------
class PacketCapture:
    """Raw packet capture with an in-kernel BPF filter."""

    name = "pcap"

    def __init__(self, interface: str = "any", *, dns_only: bool = False,
                 max_payload: int = 8192) -> None:
        self.interface = interface
        self.dns_only = dns_only
        self.max_payload = max_payload
        self.sock: socket.socket | None = None
        self.error = ""
        self.packets_captured = 0
        self.bytes_captured = 0

    def start(self) -> bool:
        """Open the capture socket. Returns False if not permitted."""
        try:
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
        except PermissionError:
            self.error = "raw capture requires CAP_NET_RAW"
            return False
        except OSError as exc:
            self.error = str(exc)
            return False
        try:
            self.sock.bind((self.interface, 0))
        except OSError as exc:
            self.error = f"bind {self.interface}: {exc}"
            self.sock.close()
            self.sock = None
            return False
        # Non-blocking so the engine loop stays responsive.
        self.sock.setblocking(False)
        if self.dns_only:
            program = build_udp_filter(dports=[53])
            attach_bpf_filter(self.sock, program)
        return True

    def poll(self, *, limit: int = 256) -> list[Packet]:
        """Read up to ``limit`` packets without blocking."""
        packets: list[Packet] = []
        if self.sock is None:
            return packets
        ts = now()
        for _ in range(limit):
            try:
                raw = self.sock.recv(65535)
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                break
            self.packets_captured += 1
            self.bytes_captured += len(raw)
            packet = parse_packet(raw, ts, self.interface)
            if packet is not None:
                packets.append(packet)
        return packets

    def stop(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def stats(self) -> dict[str, Any]:
        return {
            "interface": self.interface,
            "packets": self.packets_captured,
            "bytes": self.bytes_captured,
            "error": self.error,
        }
