"""Payload-level detection rules (the high-fidelity tier).

These rules consume decoded packets and DNS messages, so they can reason
about *what* actually crossed the wire - not merely that a socket existed.
They degrade gracefully: if raw capture is unavailable they simply never
fire, and the metadata rules continue to cover the basics.
"""

from __future__ import annotations

import re
import statistics
from collections import defaultdict, deque

from ..core.models import Alert, Severity, Signal, Stage
from .rules import Rule, RuleContext, shannon_entropy

BASE64_RE = re.compile(rb"[A-Za-z0-9+/]{80,}={0,2}")
HEX_RE = re.compile(rb"(?:[0-9a-fA-F]{2}){40,}")

# Common DoH / DoT endpoints - clear DNS over HTTPS is an exfiltration risk.
DOH_INDICATORS = (
    b"cloudflare-dns.com", b"dns.google", b"dns.quad9.net",
    b"mozilla.cloudflare-dns.com", b"doh.opera.com", b"dns.nextdns.io",
)


class DNSTXTExfilRule(Rule):
    """Large TXT records are a classic data-staging channel."""

    name = "dns_txt_exfil"
    severity = Severity.CRITICAL
    stage = Stage.RESULT
    description = "A DNS TXT record carried an unusually large payload - a strong exfiltration indicator."
    recommendation = "Block the domain and inspect the process that issued the query."
    mitre = ("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol")

    def reset(self) -> None:
        self._seen: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        blobs = signal.attrs.get("txt_records") or []
        if not blobs:
            return None
        biggest = max((len(b) for b in blobs), default=0)
        threshold = int(self.context.option(self.name, "min_bytes", 220))
        if biggest < threshold:
            return None
        domain = str(signal.entities.get("domain", ""))
        fingerprint = f"{domain}:{biggest}"
        if fingerprint in self._seen:
            return None
        self._seen.add(fingerprint)
        sample = max(blobs, key=len)
        entropy = shannon_entropy(sample.decode("ascii", "replace"))
        return self.alert(
            signal,
            title=f"Large DNS TXT payload ({biggest} bytes) via {domain or 'unknown domain'}",
            description=(
                f"A DNS TXT record of {biggest} bytes (entropy {entropy:.2f}) was returned for "
                f"{domain or 'an unknown domain'}. Oversized TXT answers are a well-known way to "
                f"stage data out of a network."
            ),
            score=min(100.0, 50.0 + biggest / 10.0),
            entities={"domain": domain},
            evidence=[
                {"ts": signal.ts, "txt_length": biggest, "entropy": round(entropy, 2),
                 "sample_hex": sample[:64].hex(), "sample_b64": sample[:80].decode("ascii", "replace")}
            ],
        )


class DNSQueryAnomalyRule(Rule):
    """Flags individual DNS queries that look like a covert channel."""

    name = "dns_query_anomaly"
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "A DNS query used an unusually long, high-entropy label."
    recommendation = "Inspect the requesting process and confirm the domain is legitimate."
    mitre = ("T1071.004", "DNS")

    def reset(self) -> None:
        self._counts: dict[str, int] = defaultdict(int)
        self._emitted: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        query = str(signal.entities.get("dns_query") or signal.entities.get("domain") or "")
        if not query or "." not in query:
            return None
        query = query.rstrip(".").lower()
        labels = query.split(".")
        longest = max((len(x) for x in labels), default=0)
        entropy = shannon_entropy(query)
        min_len = int(self.context.option(self.name, "min_label_len", 50))
        min_entropy = float(self.context.option(self.name, "min_entropy", 3.6))
        if longest < min_len and entropy < min_entropy:
            return None
        # Require repetition from the same source to avoid one-off false hits.
        key = str(signal.entities.get("src_ip", ""))
        self._counts[key] += 1
        if self._counts[key] < 3:
            return None
        fingerprint = f"{key}:{query[:32]}"
        if fingerprint in self._emitted:
            return None
        self._emitted.add(fingerprint)
        return self.alert(
            signal,
            title=f"High-entropy DNS label ({longest} chars): …{query[-36:]}",
            description=(
                f"Repeated DNS queries carrying a {longest}-character label with entropy "
                f"{entropy:.2f}. This shape matches DNS tunnelling tooling such as dnscat2, "
                f"iodine or dns2tcp."
            ),
            score=min(100.0, 45.0 + longest),
            entities={"domain": query, "dns_query": query},
            evidence=[{"ts": signal.ts, "query": query[:250], "entropy": round(entropy, 2),
                       "longest_label": longest}],
        )


class CleartextExfilRule(Rule):
    """Detects high-entropy blobs crossing the wire in the clear."""

    name = "payload_entropy_exfil"
    severity = Severity.HIGH
    stage = Stage.RESULT
    description = "An outbound payload carried a large high-entropy encoded blob."
    recommendation = "Identify the owning process and verify the transfer is expected."
    mitre = ("T1048", "Exfiltration Over Alternative Protocol")

    def reset(self) -> None:
        self._totals: dict[tuple, int] = defaultdict(int)
        self._emitted: dict[tuple, float] = {}

    def evaluate(self, signal: Signal) -> Alert | None:
        payload = signal.attrs.get("payload")
        if not payload or not isinstance(payload, (bytes, bytearray)):
            return None
        payload = bytes(payload)
        if len(payload) < 512:
            return None
        text = payload.decode("latin-1", "replace")
        blobs: list[tuple[str, bytes]] = []
        match = BASE64_RE.search(payload)
        if match:
            blobs.append(("base64", match.group(0)))
        match = HEX_RE.search(payload)
        if match:
            blobs.append(("hex", match.group(0)))
        if not blobs:
            # Fall back to whole-payload entropy for binary encrypted traffic.
            entropy = shannon_entropy(text)
            if entropy < 7.0:
                return None
            blobs.append(("binary", payload))

        kind, blob = max(blobs, key=lambda item: len(item[1]))
        dst = str(signal.entities.get("dst_ip", ""))
        dst_port = int(signal.entities.get("dst_port", 0) or 0)
        key = (dst, dst_port)
        self._totals[key] += len(blob)
        total = self._totals[key]
        threshold = int(self.context.option(self.name, "threshold_bytes", 200_000))
        if total < threshold:
            return None
        last = self._emitted.get(key, 0.0)
        if signal.ts - last < 300:
            return None
        self._emitted[key] = signal.ts
        entropy = shannon_entropy(blob.decode("latin-1", "replace"))
        return self.alert(
            signal,
            title=f"Encoded data volume to {dst}:{dst_port} ({total} bytes, {kind})",
            description=(
                f"Approximately {total} bytes of {kind}-encoded, high-entropy data "
                f"(entropy {entropy:.2f}) were sent to {dst}:{dst_port}. This pattern is "
                f"typical of staged or encoded exfiltration."
            ),
            score=min(100.0, 40.0 + total / 5000.0),
            entities={"dst_ip": dst, "dst_port": dst_port},
            evidence=[{"ts": signal.ts, "encoding": kind, "bytes": total,
                       "entropy": round(entropy, 2),
                       "sample": blob[:64].decode("latin-1", "replace")}],
        )


class DoHDetectionRule(Rule):
    """Flags DNS-over-HTTPS usage, which bypasses local DNS monitoring."""

    name = "doh_usage"
    severity = Severity.MEDIUM
    stage = Stage.PATH
    description = "The host used DNS-over-HTTPS, hiding its name resolution from local inspection."
    recommendation = "Confirm the application is approved to use DoH; otherwise block the endpoint."
    mitre = ("T1071.004", "DNS")

    def reset(self) -> None:
        self._reported: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        payload = signal.attrs.get("payload")
        if not isinstance(payload, (bytes, bytearray)):
            return None
        payload = bytes(payload)
        if not payload:
            return None
        host = ""
        for indicator in DOH_INDICATORS:
            if indicator in payload:
                host = indicator.decode()
                break
        if not host:
            # Heuristic: an HTTPS request whose path looks like a DNS query.
            if signal.entities.get("dst_port") not in (443, 8443):
                return None
            if b"/dns-query" not in payload:
                return None
            host = f"dns-query endpoint at {signal.entities.get('dst_ip')}"
        key = host
        if key in self._reported:
            return None
        self._reported.add(key)
        return self.alert(
            signal,
            title=f"DNS-over-HTTPS detected ({host})",
            description=(
                f"Traffic to {host} matches the DNS-over-HTTPS pattern. DoH encrypts name "
                f"resolution, so DNS-based detections cannot see the queried names."
            ),
            score=35.0,
            entities={"dst_ip": signal.entities.get("dst_ip"),
                      "dst_port": signal.entities.get("dst_port")},
            evidence=[{"ts": signal.ts, "indicator": host,
                       "sample": payload[:120].decode("latin-1", "replace")}],
        )


class ProtocolAnomalyRule(Rule):
    """Detects cleartext credentials and protocol mismatches."""

    name = "protocol_anomaly"
    severity = Severity.MEDIUM
    stage = Stage.RESULT
    description = "Cleartext protocol misuse was observed (credentials in traffic, or TLS on a non-TLS port)."
    recommendation = "Enable encryption for the affected protocol and rotate exposed credentials."
    mitre = ("T1040", "Network Sniffing")

    CLEAR_PORT_PATTERNS = (
        (21, rb"(?im)^USER\s"), (21, rb"(?im)^PASS\s"),
        (23, rb"(?im)^(login|username)\b"), (23, rb"(?im)^(password|pass)\b"),
    )

    def reset(self) -> None:
        self._reported: set[tuple] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        payload = signal.attrs.get("payload")
        if not isinstance(payload, (bytes, bytearray)):
            return None
        payload = bytes(payload)
        port = int(signal.entities.get("dst_port", 0) or 0)
        reason = ""
        for candidate, pattern in self.CLEAR_PORT_PATTERNS:
            if port == candidate and re.search(pattern, payload):
                reason = f"cleartext credentials on port {candidate}"
                break
        if not reason and port in (465, 587, 993) and payload[:1] and payload[0] < 0x16:
            reason = f"TLS-looking traffic on non-TLS port {port}"
        if not reason:
            return None
        key = (signal.entities.get("dst_ip"), port)
        if key in self._reported:
            return None
        self._reported.add(key)
        return self.alert(
            signal,
            title=f"Protocol anomaly: {reason}",
            description=(
                f"Traffic to {signal.entities.get('dst_ip')}:{port} exposed credentials in "
                f"cleartext or used an unexpected protocol on that port."
            ),
            score=50.0,
            entities={"dst_ip": signal.entities.get("dst_ip"), "dst_port": port},
            evidence=[{"ts": signal.ts, "reason": reason,
                       "sample": payload[:100].decode("latin-1", "replace")}],
        )


class DNSSRebindingRule(Rule):
    """Flags DNS answers that flip between very different addresses."""

    name = "dns_rebinding"
    severity = Severity.HIGH
    stage = Stage.PATH
    description = "The same hostname resolved to markedly different addresses within a short period."
    recommendation = "Verify the domain and terminate any session that followed the address change."
    mitre = ("T1556", "Modify Authentication Process")

    def reset(self) -> None:
        self._answers: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._emitted: set[str] = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        domain = str(signal.entities.get("domain", ""))
        answer = str(signal.attrs.get("answer_ip", ""))
        if not domain or not answer:
            return None
        bucket = self._answers[domain]
        bucket.append((signal.ts, answer))
        while bucket and signal.ts - bucket[0][0] > 60:
            bucket.popleft()
        if len(bucket) < 2:
            return None
        addresses = {item[1] for item in bucket}
        if len(addresses) < 2:
            return None
        # A flip between a private and a public address is the dangerous case.
        private = {a for a in addresses if a.startswith(("10.", "192.168.", "172.16.", "127."))}
        public = addresses - private
        if not (private and public):
            return None
        if domain in self._emitted:
            return None
        self._emitted.add(domain)
        return self.alert(
            signal,
            title=f"DNS rebinding pattern for {domain}",
            description=(
                f"{domain} resolved to both {', '.join(sorted(addresses))} within 60 seconds. "
                f"A public-to-private flip is the signature of a DNS rebinding attack."
            ),
            score=70.0,
            entities={"domain": domain},
            evidence=[{"ts": ts, "answer": ip} for ts, ip in list(bucket)[-10:]],
        )


class VolumeOutlierRule(Rule):
    """Detects a destination whose traffic volume breaks from its own history."""

    name = "volume_outlier"
    severity = Severity.MEDIUM
    stage = Stage.RESULT
    description = "Traffic to one destination sharply exceeded its recent baseline."
    recommendation = "Compare the transfer against the expected business flow and investigate."
    mitre = ("T1048", "Exfiltration Over Alternative Protocol")

    def reset(self) -> None:
        self._samples: dict[tuple, deque[float]] = defaultdict(deque)

    def evaluate(self, signal: Signal) -> Alert | None:
        size = int(signal.attrs.get("payload_len", 0) or 0)
        if size < 1000:
            return None
        key = (signal.entities.get("dst_ip"), signal.entities.get("dst_port"))
        bucket = self._samples[key]
        if len(bucket) >= 10:
            history = list(bucket)
            mean = statistics.fmean(history)
            stdev = statistics.pstdev(history) or 1.0
            zscore = (size - mean) / stdev
            if zscore > 6 and size > mean * 4:
                bucket.append(size)
                while len(bucket) > 50:
                    bucket.popleft()
                return self.alert(
                    signal,
                    title=f"Traffic volume outlier to {key[0]}:{key[1]}",
                    description=(
                        f"A single transfer of {size} bytes to {key[0]}:{key[1]} was "
                        f"{zscore:.1f} standard deviations above the recent mean of {mean:.0f} bytes."
                    ),
                    score=min(100.0, 30.0 + zscore * 5.0),
                    entities={"dst_ip": key[0], "dst_port": key[1]},
                    evidence=[{"ts": signal.ts, "size": size, "baseline_mean": round(mean, 1),
                               "zscore": round(zscore, 2)}],
                )
        bucket.append(size)
        while len(bucket) > 50:
            bucket.popleft()
        return None


def build_payload_rules(context: RuleContext) -> list[Rule]:
    """Instantiate the payload-tier rules."""
    return [
        DNSTXTExfilRule(context),
        DNSQueryAnomalyRule(context),
        CleartextExfilRule(context),
        DoHDetectionRule(context),
        ProtocolAnomalyRule(context),
        DNSSRebindingRule(context),
        VolumeOutlierRule(context),
    ]
