"""Threat intelligence enrichment.

An alert that says "connected to 198.51.100.5" is much more useful
when it also says "198.51.100.5 is listed as a command and control
server in three feeds". This module adds that context.

The design follows the rule that a monitoring tool must never become a
network client without being told to:

* a **local feed** always works - a plain text or JSON file of
  indicators, with no network access at all;
* a **remote provider** is only contacted when its key is configured
  *and* the operator explicitly enables it;
* every lookup is **time limited and cached**, so a busy host cannot
  turn the engine into a client of an external API;
* a provider that fails is **silenced** after a few failures, so a
  broken feed never slows the detection down.

Supported indicators: IP addresses, hostnames and file hashes.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: The verdict of a lookup.
CLEAN = "clean"
UNKNOWN = "unknown"
SUSPICIOUS = "suspicious"
MALICIOUS = "malicious"

#: How long a lookup is cached.
CACHE_SECONDS = 3600.0
#: How long a failing provider is paused.
FAILURE_BACKOFF = 300.0
#: The maximum number of lookups per cycle.
MAX_LOOKUPS_PER_CYCLE = 20

_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_HASH = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


@dataclass(slots=True)
class Indicator:
    """One indicator from a feed."""

    value: str
    kind: str = "ip"
    verdict: str = MALICIOUS
    source: str = ""
    tags: list[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "kind": self.kind,
            "verdict": self.verdict,
            "source": self.source,
            "tags": list(self.tags),
            "note": self.note,
        }


@dataclass(slots=True)
class Verdict:
    """The result of a lookup."""

    value: str
    verdict: str = UNKNOWN
    source: str = ""
    tags: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def score(self) -> float:
        return {MALICIOUS: 100.0, SUSPICIOUS: 60.0, UNKNOWN: 0.0,
                CLEAN: -10.0}.get(self.verdict, 0.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "verdict": self.verdict,
            "source": self.source,
            "tags": list(self.tags),
            "note": self.note,
            "score": self.score,
        }


class LocalFeed:
    """A feed that lives on the disk.

    Three formats are understood:

    * a plain text file, one indicator per line, ``#`` starts a
      comment;
    * a JSON list of strings;
    * a JSON object mapping the indicator to its metadata.
    """

    def __init__(self, path: str | Path, *, name: str = "") -> None:
        self.path = Path(path).expanduser()
        self.name = name or self.path.stem
        self.indicators: dict[str, Indicator] = {}
        self.loaded = False
        self.error = ""

    def load(self) -> int:
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self.error = str(exc)
            return 0
        self.indicators.clear()
        stripped = text.strip()
        if stripped.startswith("[") or stripped.startswith("{"):
            try:
                self._load_json(json.loads(stripped))
            except ValueError as exc:
                self.error = f"invalid JSON: {exc}"
                return 0
        else:
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split(",")
                value = parts[0].strip()
                if not value:
                    continue
                tags = [part.strip() for part in parts[1:] if part.strip()]
                self._add(value, tags)
        self.loaded = True
        return len(self.indicators)

    def _load_json(self, document: Any) -> None:
        if isinstance(document, list):
            for item in document:
                if isinstance(item, str):
                    self._add(item, [])
                elif isinstance(item, dict):
                    value = str(item.get("value") or item.get("indicator") or "")
                    if value:
                        self._add(value, [str(tag) for tag in item.get("tags", [])],
                                  verdict=str(item.get("verdict") or MALICIOUS),
                                  note=str(item.get("note") or ""))
        elif isinstance(document, dict):
            for value, meta in document.items():
                if isinstance(meta, dict):
                    self._add(str(value),
                              [str(tag) for tag in meta.get("tags", [])],
                              verdict=str(meta.get("verdict") or MALICIOUS),
                              note=str(meta.get("note") or ""))
                elif isinstance(meta, list):
                    self._add(str(value), [str(tag) for tag in meta])
                else:
                    self._add(str(value), [])

    def _add(self, value: str, tags: list[str], *, verdict: str = MALICIOUS,
             note: str = "") -> None:
        kind = classify(value)
        self.indicators[value.lower()] = Indicator(
            value=value, kind=kind, verdict=verdict, source=self.name,
            tags=tags, note=note)

    def lookup(self, value: str) -> Verdict | None:
        indicator = self.indicators.get(value.lower())
        if indicator is None:
            return None
        return Verdict(value=value, verdict=indicator.verdict,
                       source=indicator.source, tags=list(indicator.tags),
                       note=indicator.note)


def classify(value: str) -> str:
    """The kind of an indicator."""
    text = value.strip().lower()
    if _IPV4.match(text):
        return "ip"
    if _HASH.match(text):
        return "hash"
    if "." in text and " " not in text:
        return "domain"
    return "other"


class RemoteProvider:
    """The base class of a network intelligence provider."""

    name = "provider"
    #: The kind of indicator this provider understands.
    kind = "ip"
    timeout = 5.0

    def __init__(self, key: str = "", *, enabled: bool = False) -> None:
        self.key = key
        self.enabled = enabled and bool(key)
        self.failures = 0
        self.paused_until = 0.0

    def available(self) -> bool:
        return self.enabled and time.time() >= self.paused_until

    def lookup(self, value: str) -> Verdict | None:
        if not self.available():
            return None
        try:
            verdict = self._lookup(value)
        except Exception:
            self.failures += 1
            if self.failures >= 3:
                self.paused_until = time.time() + FAILURE_BACKOFF
            return None
        self.failures = 0
        return verdict

    def _lookup(self, value: str) -> Verdict | None:
        raise NotImplementedError


class AbuseIPDB(RemoteProvider):
    """The AbuseIPDB reputation service."""

    name = "abuseipdb"
    kind = "ip"

    def _lookup(self, value: str) -> Verdict | None:
        url = ("https://api.abuseipdb.com/api/v2/check?"
               + urllib.parse.urlencode({"ipAddress": value,
                                         "maxAgeInDays": 90}))
        request = urllib.request.Request(url, headers={
            "Key": self.key, "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            document = json.loads(response.read().decode("utf-8", "replace"))
        data = document.get("data") or {}
        confidence = int(data.get("abuseConfidenceScore", 0) or 0)
        reports = int(data.get("totalReports", 0) or 0)
        if confidence >= 85:
            verdict = MALICIOUS
        elif confidence >= 30 or reports > 0:
            verdict = SUSPICIOUS
        else:
            verdict = CLEAN
        tags = [str(tag) for tag in data.get("tags", []) or []]
        return Verdict(value=value, verdict=verdict, source=self.name,
                       tags=tags,
                       note=f"confidence {confidence}%, {reports} reports")


class VirusTotal(RemoteProvider):
    """The VirusTotal reputation service."""

    name = "virustotal"
    kind = "ip"

    def _lookup(self, value: str) -> Verdict | None:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        request = urllib.request.Request(url, headers={
            "x-apikey": self.key, "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            document = json.loads(response.read().decode("utf-8", "replace"))
        stats = ((document.get("data") or {}).get("attributes") or {}).get(
            "last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        total = sum(int(value or 0) for value in stats.values())
        if malicious >= 5:
            verdict = MALICIOUS
        elif malicious > 0:
            verdict = SUSPICIOUS
        else:
            verdict = CLEAN
        return Verdict(value=value, verdict=verdict, source=self.name,
                       note=f"{malicious}/{total} engines flagged it")


class Enricher:
    """The enrichment service: local feeds plus the optional providers."""

    def __init__(self, *, feeds: Iterable[str | Path] = (),
                 providers: Iterable[RemoteProvider] = (),
                 cache_seconds: float = CACHE_SECONDS) -> None:
        self.feeds: list[LocalFeed] = [LocalFeed(path) for path in feeds]
        self.providers: list[RemoteProvider] = list(providers)
        self.cache_seconds = cache_seconds
        self._cache: dict[str, tuple[float, Verdict]] = {}
        self.lookups = 0
        self.hits = 0

    def load_feeds(self) -> int:
        total = 0
        for feed in self.feeds:
            total += feed.load()
        return total

    def lookup(self, value: str) -> Verdict:
        """Look one indicator up, using the cache when possible."""
        if not value:
            return Verdict(value=value)
        key = value.lower()
        cached = self._cache.get(key)
        if cached is not None and (time.time() - cached[0]) < self.cache_seconds:
            return cached[1]
        self.lookups += 1
        verdict = self._lookup_uncached(value)
        if verdict.verdict in (MALICIOUS, SUSPICIOUS):
            self.hits += 1
        self._cache[key] = (time.time(), verdict)
        return verdict

    def _lookup_uncached(self, value: str) -> Verdict:
        for feed in self.feeds:
            found = feed.lookup(value)
            if found is not None:
                return found
        kind = classify(value)
        for provider in self.providers:
            if provider.kind != kind:
                continue
            found = provider.lookup(value)
            if found is not None:
                return found
        return Verdict(value=value, verdict=UNKNOWN)

    def enrich_alert(self, alert: Any) -> dict[str, Any]:
        """The enrichment of one alert."""
        entities = getattr(alert, "entities", {}) or {}
        candidates: list[str] = []
        for key in ("src_ip", "dst_ip", "dst_host", "dns_query"):
            value = entities.get(key)
            if value and classify(str(value)) in ("ip", "domain"):
                candidates.append(str(value))
        for key in ("sha256", "md5", "sha1"):
            value = entities.get(key)
            if value:
                candidates.append(str(value))
        if not candidates:
            return {}
        verdicts: list[Verdict] = []
        for candidate in candidates[:4]:
            verdict = self.lookup(candidate)
            if verdict.verdict in (MALICIOUS, SUSPICIOUS):
                verdicts.append(verdict)
        if not verdicts:
            return {}
        worst = max(verdicts, key=lambda item: item.score)
        tags: list[str] = []
        sources: list[str] = []
        for verdict in verdicts:
            sources.append(verdict.source)
            for tag in verdict.tags:
                if tag not in tags:
                    tags.append(tag)
        return {
            "intel_verdict": worst.verdict,
            "intel_sources": ",".join(sorted(set(sources))),
            "intel_tags": ",".join(tags),
            "intel_indicators": ",".join(verdict.value for verdict in verdicts),
            "intel_score": worst.score,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "feeds": [{"name": feed.name, "path": str(feed.path),
                       "indicators": len(feed.indicators),
                       "error": feed.error}
                      for feed in self.feeds],
            "providers": [{"name": provider.name, "enabled": provider.enabled,
                           "paused": time.time() < provider.paused_until}
                          for provider in self.providers],
            "lookups": self.lookups,
            "hits": self.hits,
            "cached": len(self._cache),
        }


def build_from_config(config: Any) -> Enricher:
    """Build the enricher from the engine configuration."""
    feeds = [str(path) for path in (config.get("intel.feed_paths", []) or [])]
    providers: list[RemoteProvider] = []
    if config.get("intel.abuseipdb_enabled", False):
        providers.append(AbuseIPDB(
            str(config.get("intel.abuseipdb_key", "") or ""),
            enabled=True))
    if config.get("intel.virustotal_enabled", False):
        providers.append(VirusTotal(
            str(config.get("intel.virustotal_key", "") or ""),
            enabled=True))
    enricher = Enricher(feeds=feeds, providers=providers)
    enricher.load_feeds()
    return enricher
