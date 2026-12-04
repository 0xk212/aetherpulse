"""Bridge between decoded packets and the signal pipeline.

The capture layer speaks packets; the rule layer speaks signals. This
module converts between the two, and enriches each signal with the context
needed by the payload rules (DNS names, TXT payloads, byte counts).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..core.models import Severity, Signal, Stage
from .capture import Packet, parse_dns

# Ports where a DNS message is expected.
DNS_PORTS = {53, 5353, 853}


def packet_to_signal(packet: Packet, host: str = "localhost") -> Signal:
    """Convert a packet into a normalised network signal."""
    entities: dict[str, Any] = {
        "src_ip": packet.src_ip,
        "src_port": packet.src_port,
        "dst_ip": packet.dst_ip,
        "dst_port": packet.dst_port,
        "proto": packet.proto,
        "direction": packet.direction,
    }
    attrs: dict[str, Any] = {
        "payload_len": len(packet.payload),
        "packet_len": packet.length,
    }
    action = "packet"
    stage = Stage.PATH
    severity = Severity.INFO

    if packet.proto == "arp":
        # The ARP traffic is behaviour of its own: a scan asks for many
        # addresses, a spoofing attack answers for addresses it does
        # not own.
        action = "arp_request" if packet.arp_op == 1 else "arp_reply"
        entities["arp_op"] = packet.arp_op
        entities["src_mac"] = packet.src_mac
        entities["dst_mac"] = packet.dst_mac
        entities["target_ip"] = packet.dst_ip
        attrs["arp_request"] = packet.arp_op == 1
        attrs["arp_reply"] = packet.arp_op == 2
    elif packet.dst_port in DNS_PORTS or packet.src_port in DNS_PORTS:
        message = parse_dns(packet.payload)
        if message is not None:
            action = "dns_response" if message.is_response else "dns_query"
            attrs["dns_txid"] = message.txid
            attrs["dns_rcode"] = message.rcode
            attrs["dns_truncated"] = message.truncated
            attrs["txt_records"] = list(message.txt_records)
            if message.questions:
                query = message.questions[0][0]
                entities["domain"] = query
                entities["dns_query"] = query
                attrs["dns_type"] = message.questions[0][1]
            if message.answers:
                first = message.answers[0]
                entities["domain"] = entities.get("domain", first[0])
                if first[1] in (1, 28):
                    try:
                        import socket as _socket
                        family = _socket.AF_INET if first[1] == 1 else _socket.AF_INET6
                        attrs["answer_ip"] = _socket.inet_ntop(family, first[2])
                    except (OSError, ValueError):
                        pass

    # Attach the payload itself only for the rules that need it, and only
    # for small samples, so memory stays bounded.
    if packet.payload and len(packet.payload) <= 8192:
        attrs["payload"] = packet.payload

    return Signal(
        ts=packet.ts, collector="pcap", host=host,
        category="network", action=action,
        stage_hint=stage, severity_hint=severity,
        entities=entities, attrs=attrs,
        raw=f"{packet.proto} {packet.src_ip}:{packet.src_port} -> "
            f"{packet.dst_ip}:{packet.dst_port} len={packet.length}",
    )


class PacketSignalBridge:
    """Batches packets into signals with a bounded per-cycle budget."""

    def __init__(self, host: str = "localhost", *, max_per_cycle: int = 512,
                 min_payload_for_payload_rules: int = 64) -> None:
        self.host = host
        self.max_per_cycle = max_per_cycle
        self.min_payload_for_payload_rules = min_payload_for_payload_rules
        self.packets_seen = 0
        self.signals_emitted = 0

    def convert(self, packets: Iterable[Packet]) -> list[Signal]:
        signals: list[Signal] = []
        for packet in packets:
            if len(signals) >= self.max_per_cycle:
                break
            self.packets_seen += 1
            signal = packet_to_signal(packet, self.host)
            # Tiny payloads carry no analytic value for payload rules.
            if len(packet.payload) < self.min_payload_for_payload_rules:
                signal.attrs.pop("payload", None)
            signals.append(signal)
            self.signals_emitted += 1
        return signals
