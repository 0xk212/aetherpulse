"""Offline PCAP analysis.

Reading a capture file needs no privileges at all, which makes it the most
powerful tier available to an unprivileged analyst: full payloads, full DNS
visibility, complete byte accounting.

Two file formats are understood:

* the classic ``pcap`` format, in both endiannesses, with microsecond or
  nanosecond timestamps;
* the ``pcapng`` format, with several sections, several interfaces per
  section and the timestamp resolution of every interface taken from its
  own options.

Both formats support the Ethernet, raw IP, Linux cooked (SLL) and loopback
link types.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .capture import Packet, parse_packet

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_NULL = 0
LINKTYPE_LOOP = 108

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAP_MAGIC_NS_LE = 0xA1B23C4D
PCAP_MAGIC_NS_BE = 0x4D3CB2A1

#: The pcapng block types the reader understands.
PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_IDB = 0x00000001
PCAPNG_PB = 0x00000002
PCAPNG_SPB = 0x00000003
PCAPNG_NRB = 0x00000004
PCAPNG_ISB = 0x00000005
PCAPNG_EPB = 0x00000006

#: The block types that are known, so that the endianness of a file can
#: be guessed from the first block.
PCAPNG_BLOCKS = (PCAPNG_IDB, PCAPNG_PB, PCAPNG_SPB, PCAPNG_NRB,
                 PCAPNG_ISB, PCAPNG_EPB)

#: The byte order magic of a pcapng section header block.
PCAPNG_BYTE_ORDER = 0x1A2B3C4D


@dataclass(slots=True)
class PcapStats:
    packets: int = 0
    bytes: int = 0
    malformed: int = 0
    link_type: int = 0
    duration: float = 0.0
    first_ts: float = 0.0
    last_ts: float = 0.0
    protocols: dict[str, int] = field(default_factory=dict)
    endpoints: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class PcapInterface:
    """One interface of a pcapng section."""
    link_type: int = LINKTYPE_ETHERNET
    snaplen: int = 0
    name: str = ""
    #: The timestamp resolution, in seconds per tick.
    resolution: float = 1e-6


def _interface_of(interfaces: list[PcapInterface], interface_id: int) -> PcapInterface:
    """The interface of a packet block, or a safe default."""
    if 0 <= interface_id < len(interfaces):
        return interfaces[interface_id]
    return PcapInterface()


def _parse_options(options: bytes) -> dict[str, Any]:
    """The pcapng options of a block.

    Every option is a code, a length and the value. Only the two the
    reader needs are decoded: the timestamp resolution and the name of
    the interface.
    """
    result: dict[str, Any] = {}
    position = 0
    while position + 4 <= len(options):
        code, length = struct.unpack("<HH", options[position:position + 4])
        position += 4
        if code == 0:  # opt_endofopt
            break
        value = options[position:position + length]
        position += length + ((4 - length % 4) % 4)
        if code == 9 and value:  # if_tsresol
            raw = value[0]
            if raw & 0x80:
                result["if_tsresol"] = float(2 ** (raw & 0x7F))
            else:
                result["if_tsresol"] = float(10 ** -raw)
        elif code == 2:  # if_name
            result["if_name"] = value.split(b"\x00")[0].decode("utf-8", "replace")
    return result


class PcapReader:
    """Streaming reader for classic pcap and pcapng files."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.stats = PcapStats()
        self.error = ""
        #: "pcap" or "pcapng".
        self.format = ""
        #: The interfaces of a pcapng file.
        self.interfaces: list[PcapInterface] = []

    def _detect_format(self) -> tuple[str, int, bool, int]:
        """Return (format, link_type, little_endian, nanosecond)."""
        with self.path.open("rb") as handle:
            head = handle.read(24)
        if len(head) < 24:
            raise ValueError("file too short to be a pcap")
        magic = struct.unpack("<I", head[:4])[0]
        if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE):
            little = True
            nanos = magic == PCAP_MAGIC_NS_LE
        elif magic in (PCAP_MAGIC_BE, PCAP_MAGIC_NS_BE):
            little = False
            nanos = magic == PCAP_MAGIC_NS_BE
        elif struct.unpack(">I", head[:4])[0] == PCAPNG_SHB:
            # The link types of a pcapng file are per interface, so the
            # first section is parsed by the pcapng reader itself.
            return "pcapng", LINKTYPE_ETHERNET, True, False
        else:
            raise ValueError("unrecognised magic number")
        link_type = struct.unpack("<I" if little else ">I", head[20:24])[0]
        return "pcap", link_type, little, nanos

    def packets(self) -> Iterator[Packet]:
        """Yield decoded packets from the capture."""
        try:
            file_format, link_type, little, nanos = self._detect_format()
        except (OSError, ValueError) as exc:
            self.error = str(exc)
            return
        self.format = file_format
        if file_format == "pcapng":
            yield from self._packets_pcapng()
            return
        self.stats.link_type = link_type
        endian = "<" if little else ">"
        with self.path.open("rb") as handle:
            handle.seek(24)
            while True:
                header = handle.read(16)
                if len(header) < 16:
                    break
                ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", header)
                data = handle.read(incl_len)
                if len(data) < incl_len:
                    self.stats.malformed += 1
                    break
                ts = ts_sec + (ts_frac / 1_000_000_000.0 if nanos else ts_frac / 1_000_000.0)
                self.stats.packets += 1
                self.stats.bytes += orig_len
                if not self.stats.first_ts:
                    self.stats.first_ts = ts
                self.stats.last_ts = ts
                packet = self._decode(data, ts, link_type)
                if packet is None:
                    self.stats.malformed += 1
                    continue
                self.stats.protocols[packet.proto] = self.stats.protocols.get(packet.proto, 0) + 1
                for endpoint in (packet.src_ip, packet.dst_ip):
                    if endpoint:
                        self.stats.endpoints[endpoint] = self.stats.endpoints.get(endpoint, 0) + 1
                yield packet
        self.stats.duration = max(0.0, self.stats.last_ts - self.stats.first_ts)

    # -- pcapng ------------------------------------------------------------
    def _packets_pcapng(self) -> Iterator[Packet]:
        """Read a pcapng file: sections, interfaces and packet blocks."""
        endian = "<"
        interfaces: list[PcapInterface] = []
        with self.path.open("rb") as handle:
            while True:
                head = handle.read(8)
                if len(head) < 8:
                    break
                block_type = struct.unpack(endian + "I", head[:4])[0]
                if block_type == PCAPNG_SHB:
                    # The byte order magic decides the endianness of the
                    # whole section.
                    body = handle.read(16)
                    if len(body) < 16:
                        self.stats.malformed += 1
                        break
                    magic = struct.unpack("<I", body[:4])[0]
                    if magic == PCAPNG_BYTE_ORDER:
                        endian = "<"
                    elif struct.unpack(">I", body[:4])[0] == PCAPNG_BYTE_ORDER:
                        endian = ">"
                    else:
                        self.error = "the pcapng byte order magic is wrong"
                        break
                    total = struct.unpack(endian + "I", head[4:8])[0]
                    if total < 28:
                        self.stats.malformed += 1
                        break
                    # What is left of the block: the options and the
                    # trailing length.
                    remaining = total - 8 - 16 - 4
                    if remaining > 0:
                        handle.read(remaining)
                    handle.read(4)  # the trailing block length
                    interfaces = []
                    self.interfaces = interfaces
                    continue
                if block_type not in PCAPNG_BLOCKS:
                    # An unknown block: its length tells us how to skip it.
                    total = struct.unpack(endian + "I", head[4:8])[0]
                    if total < 12:
                        self.stats.malformed += 1
                        break
                    handle.read(total - 8)
                    continue
                total = struct.unpack(endian + "I", head[4:8])[0]
                if total < 12:
                    self.stats.malformed += 1
                    break
                body = handle.read(total - 8)
                if len(body) < total - 8:
                    self.stats.malformed += 1
                    break
                if block_type == PCAPNG_IDB:
                    interface = self._parse_interface(body)
                    interfaces.append(interface)
                    self.interfaces = interfaces
                    continue
                if block_type == PCAPNG_EPB:
                    packet = self._parse_enhanced(body, endian, interfaces)
                elif block_type == PCAPNG_PB:
                    packet = self._parse_packet_block(body, endian, interfaces)
                elif block_type == PCAPNG_SPB:
                    packet = self._parse_simple(body, interfaces)
                else:
                    packet = None
                if packet is None:
                    continue
                self.stats.packets += 1
                self.stats.bytes += packet.length
                if not self.stats.first_ts:
                    self.stats.first_ts = packet.ts
                self.stats.last_ts = packet.ts
                self.stats.protocols[packet.proto] = self.stats.protocols.get(packet.proto, 0) + 1
                for endpoint in (packet.src_ip, packet.dst_ip):
                    if endpoint:
                        self.stats.endpoints[endpoint] = self.stats.endpoints.get(endpoint, 0) + 1
                yield packet
        self.stats.duration = max(0.0, self.stats.last_ts - self.stats.first_ts)

    @staticmethod
    def _parse_interface(body: bytes) -> PcapInterface:
        """An interface description block."""
        if len(body) < 8:
            return PcapInterface()
        link_type, _reserved, snaplen = struct.unpack("<HHI", body[:8])
        interface = PcapInterface(link_type=link_type, snaplen=snaplen)
        # The options follow the fixed part of the block.
        options = body[8:-4] if len(body) > 12 else b""
        interface.resolution = _parse_options(options).get("if_tsresol", 1e-6)
        interface.name = _parse_options(options).get("if_name", "")
        return interface

    def _parse_enhanced(self, body: bytes, endian: str,
                        interfaces: list[PcapInterface]) -> Packet | None:
        """An enhanced packet block."""
        if len(body) < 20:
            self.stats.malformed += 1
            return None
        interface_id, ts_high, ts_low, caplen, origlen = struct.unpack(
            endian + "IIIII", body[:20])
        interface = _interface_of(interfaces, interface_id)
        data = body[20:20 + caplen]
        if len(data) < caplen:
            self.stats.malformed += 1
            return None
        ticks = (ts_high << 32) | ts_low
        ts = ticks * interface.resolution
        packet = self._decode(data, ts, interface.link_type)
        if packet is not None and packet.length < origlen:
            packet.length = origlen
        return packet

    def _parse_packet_block(self, body: bytes, endian: str,
                            interfaces: list[PcapInterface]) -> Packet | None:
        """The obsolete packet block."""
        if len(body) < 20:
            self.stats.malformed += 1
            return None
        interface_id, _drops = struct.unpack(endian + "HH", body[:4])
        ts_high, ts_low, caplen, origlen = struct.unpack(
            endian + "IIII", body[4:20])
        interface = _interface_of(interfaces, interface_id)
        data = body[20:20 + caplen]
        if len(data) < caplen:
            self.stats.malformed += 1
            return None
        ticks = (ts_high << 32) | ts_low
        ts = ticks * interface.resolution
        packet = self._decode(data, ts, interface.link_type)
        if packet is not None and packet.length < origlen:
            packet.length = origlen
        return packet

    def _parse_simple(self, body: bytes,
                      interfaces: list[PcapInterface]) -> Packet | None:
        """A simple packet block: no timestamp, no interface."""
        if len(body) < 4:
            self.stats.malformed += 1
            return None
        origlen = struct.unpack("<I", body[:4])[0]
        interface = interfaces[0] if interfaces else PcapInterface()
        data = body[4:4 + origlen]
        if len(data) < origlen:
            data = body[4:-4]
        if not data:
            self.stats.malformed += 1
            return None
        # The simple packet block has no timestamp of its own.
        return self._decode(data, self.stats.last_ts, interface.link_type)

    def _decode(self, data: bytes, ts: float, link_type: int) -> Packet | None:
        if link_type == LINKTYPE_ETHERNET:
            return parse_packet(data, ts, "pcap")
        if link_type == LINKTYPE_RAW:
            # No link header - prepend a fake Ethernet header.
            return parse_packet(b"\x00" * 12 + b"\x08\x00" + data, ts, "pcap")
        if link_type in (LINKTYPE_NULL, LINKTYPE_LOOP):
            if len(data) < 4:
                return None
            family = struct.unpack("<I", data[:4])[0]
            ethertype = 0x0800 if family == 2 else 0x86DD
            return parse_packet(b"\x00" * 12 + struct.pack("!H", ethertype) + data[4:], ts, "pcap")
        if link_type == LINKTYPE_LINUX_SLL:
            if len(data) < 16:
                return None
            ethertype = struct.unpack("!H", data[14:16])[0]
            return parse_packet(b"\x00" * 12 + struct.pack("!H", ethertype) + data[16:], ts, "pcap")
        return None


def analyse_file(path: str | Path, *, max_packets: int = 500_000) -> dict[str, Any]:
    """Analyse a pcap file and return a structured summary."""
    reader = PcapReader(path)
    flows: dict[tuple, dict[str, Any]] = {}
    dns_queries: dict[str, int] = {}
    dns_domains: dict[str, int] = {}
    total_payload = 0
    count = 0

    from .capture import parse_dns

    for packet in reader.packets():
        count += 1
        if count > max_packets:
            break
        total_payload += len(packet.payload)
        key = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port, packet.proto)
        flow = flows.get(key)
        if flow is None:
            flow = {
                "src_ip": packet.src_ip, "src_port": packet.src_port,
                "dst_ip": packet.dst_ip, "dst_port": packet.dst_port,
                "proto": packet.proto, "packets": 0, "bytes": 0, "payload_bytes": 0,
                "first_ts": packet.ts, "last_ts": packet.ts,
            }
            flows[key] = flow
        flow["packets"] += 1
        flow["bytes"] += packet.length
        flow["payload_bytes"] += len(packet.payload)
        flow["last_ts"] = packet.ts

        if packet.dst_port in (53, 5353) or packet.src_port in (53, 5353):
            message = parse_dns(packet.payload)
            if message is not None:
                if message.is_response:
                    dns_queries["responses"] = dns_queries.get("responses", 0) + 1
                else:
                    dns_queries["queries"] = dns_queries.get("queries", 0) + 1
                for name in message.query_names:
                    dns_domains[name] = dns_domains.get(name, 0) + 1

    top_flows = sorted(flows.values(), key=lambda f: f["payload_bytes"], reverse=True)[:50]
    top_domains = sorted(dns_domains.items(), key=lambda kv: kv[1], reverse=True)[:50]
    return {
        "file": str(Path(path)),
        "error": reader.error,
        "format": reader.format,
        "packets": reader.stats.packets,
        "bytes": reader.stats.bytes,
        "duration": round(reader.stats.duration, 3),
        "link_type": reader.stats.link_type,
        "interfaces": [{"name": interface.name,
                        "link_type": interface.link_type,
                        "resolution": interface.resolution}
                       for interface in reader.interfaces],
        "protocols": reader.stats.protocols,
        "endpoints": dict(sorted(reader.stats.endpoints.items(),
                                 key=lambda kv: kv[1], reverse=True)[:30]),
        "unique_flows": len(flows),
        "total_payload_bytes": total_payload,
        "top_flows": top_flows,
        "dns": {"counts": dns_queries, "top_domains": top_domains},
    }
