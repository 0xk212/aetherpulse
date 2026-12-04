"""Alert dispatch to external channels.

A detection is only useful if it reaches someone. This module dispatches
alerts to one or more sinks without adding a dependency:

``jsonl``    append newline-delimited JSON to a file (for log shippers)
``syslog``   write to the local syslog via the standard library
``webhook``  POST the alert as JSON to an HTTP endpoint
``stdout``   print a formatted line (the default)

All network dispatch is non-blocking: a slow or dead endpoint must never
stall the monitoring loop.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, ClassVar

from ..core.models import Alert, Incident, Severity

SEVERITY_EMOJI = {
    Severity.INFO: "INFO",
    Severity.LOW: "LOW",
    Severity.MEDIUM: "MED",
    Severity.HIGH: "HIGH",
    Severity.CRITICAL: "CRIT",
}


@dataclass(slots=True)
class DispatchResult:
    channel: str
    ok: bool
    detail: str = ""


class AlertChannel:
    """Base class for alert sinks."""

    name = "base"

    def send_alert(self, alert: Alert) -> DispatchResult:
        raise NotImplementedError

    def send_incident(self, incident: Incident) -> DispatchResult:
        return DispatchResult(self.name, True, "not supported")

    def close(self) -> None:
        """Release any resources."""


class StdoutChannel(AlertChannel):
    """Prints a compact, human-readable line."""

    name = "stdout"

    def __init__(self, stream: Any = None) -> None:
        self.stream = stream or sys.stderr

    def send_alert(self, alert: Alert) -> DispatchResult:
        tag = SEVERITY_EMOJI.get(alert.severity, "INFO")
        line = (f"[{tag}] {alert.rule}: {alert.title} "
                f"({alert.entities.get('src_ip', '-')} -> {alert.entities.get('dst_ip', '-')})")
        try:
            print(line, file=self.stream, flush=True)
        except Exception as exc:
            return DispatchResult(self.name, False, str(exc))
        return DispatchResult(self.name, True)


class JsonlChannel(AlertChannel):
    """Appends newline-delimited JSON to a file."""

    name = "jsonl"

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = str(path)
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._lock = threading.Lock()

    def _write(self, payload: dict[str, Any]) -> DispatchResult:
        try:
            with self._lock, open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
            return DispatchResult(self.name, True)
        except OSError as exc:
            return DispatchResult(self.name, False, str(exc))

    def send_alert(self, alert: Alert) -> DispatchResult:
        return self._write({"type": "alert", "ts": time.time(), **alert.to_dict()})

    def send_incident(self, incident: Incident) -> DispatchResult:
        return self._write({"type": "incident", "ts": time.time(), **incident.to_dict()})


class SyslogChannel(AlertChannel):
    """Writes to the local syslog."""

    name = "syslog"

    PRIORITY: ClassVar[dict[Severity, str]] = {
        Severity.INFO: "info", Severity.LOW: "info", Severity.MEDIUM: "warning",
        Severity.HIGH: "warning", Severity.CRITICAL: "critical",
    }

    def __init__(self, address: str = "/dev/log", facility: str = "auth") -> None:
        self.address = address
        self.facility = facility
        self._log = None
        try:
            import logging
            import logging.handlers
            handler = logging.handlers.SysLogHandler(address=address)
            logger = logging.getLogger(f"aetherpulse.{address}")
            logger.addHandler(handler)
            logger.setLevel(logging.INFO)
            self._log = logger
        except Exception:
            self._log = None

    def send_alert(self, alert: Alert) -> DispatchResult:
        if self._log is None:
            return DispatchResult(self.name, False, "syslog unavailable")
        level = self.PRIORITY.get(alert.severity, "info")
        try:
            self._log.log(getattr(__import__("logging"), level.upper(), 20),
                          "%s: %s | %s", alert.rule, alert.title,
                          alert.description[:200])
        except Exception as exc:
            return DispatchResult(self.name, False, str(exc))
        return DispatchResult(self.name, True)


class WebhookChannel(AlertChannel):
    """POSTs alerts to an HTTP endpoint.

    Dispatch happens on a worker thread so a slow endpoint cannot slow
    down detection.
    """

    name = "webhook"

    def __init__(self, url: str, *, token: str = "", timeout: float = 5.0,
                 min_severity: Severity = Severity.MEDIUM) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout
        self.min_severity = min_severity
        self._queue: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._running = False
        self.sent = 0
        self.failed = 0

    def start(self) -> None:
        self._running = True
        self._worker = threading.Thread(target=self._run, daemon=True,
                                        name="aetherpulse-webhook")
        self._worker.start()

    def _run(self) -> None:
        while self._running:
            with self._lock:
                batch = self._queue[:20]
                self._queue = self._queue[20:]
            for payload in batch:
                self._post(payload)
            time.sleep(0.5)

    def _post(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.url, data=body, headers=headers,
                                         method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                response.read()
            self.sent += 1
        except (urllib.error.URLError, OSError, ValueError):
            self.failed += 1

    def _enqueue(self, payload: dict[str, Any]) -> DispatchResult:
        with self._lock:
            if len(self._queue) > 1000:
                self._queue.pop(0)
            self._queue.append(payload)
        return DispatchResult(self.name, True, "queued")

    def send_alert(self, alert: Alert) -> DispatchResult:
        if alert.severity.rank < self.min_severity.rank:
            return DispatchResult(self.name, True, "below threshold")
        return self._enqueue({"kind": "alert", **alert.to_dict()})

    def send_incident(self, incident: Incident) -> DispatchResult:
        return self._enqueue({"kind": "incident", **incident.to_dict()})

    def close(self) -> None:
        self._running = False


class Dispatcher:
    """Fans alerts out to every configured channel."""

    def __init__(self, channels: Iterable[AlertChannel] | None = None,
                 *, min_severity: Severity = Severity.LOW) -> None:
        self.channels = list(channels or [])
        self.min_severity = min_severity
        self.results: list[DispatchResult] = []

    def add(self, channel: AlertChannel) -> None:
        self.channels.append(channel)

    def alert(self, alert: Alert) -> list[DispatchResult]:
        if alert.severity.rank < self.min_severity.rank:
            return []
        results = []
        for channel in self.channels:
            try:
                results.append(channel.send_alert(alert))
            except Exception as exc:
                results.append(DispatchResult(channel.name, False, str(exc)))
        self.results.extend(results)
        return results

    def incident(self, incident: Incident) -> list[DispatchResult]:
        results = []
        for channel in self.channels:
            try:
                results.append(channel.send_incident(incident))
            except Exception as exc:
                results.append(DispatchResult(channel.name, False, str(exc)))
        self.results.extend(results)
        return results

    def close(self) -> None:
        for channel in self.channels:
            try:
                channel.close()
            except Exception:
                pass


def build_from_config(config: Any) -> Dispatcher:
    """Build a dispatcher from the configuration."""
    dispatcher = Dispatcher(min_severity=Severity(
        str(config.get("alert.min_severity", "low"))))
    channels = list(config.get("alert.channels", []) or [])
    for name in channels:
        key = str(name).lower()
        if key == "stdout":
            dispatcher.add(StdoutChannel())
        elif key == "jsonl":
            path = config.get("alert.jsonl_path", "")
            if not path:
                data_dir = config.path_value("core.data_dir", "~/.local/share/aetherpulse")
                path = str(data_dir / "alerts.jsonl")
            dispatcher.add(JsonlChannel(path))
        elif key == "syslog":
            dispatcher.add(SyslogChannel(
                address=str(config.get("alert.syslog_address", "/dev/log"))))
        elif key == "webhook":
            url = config.get("alert.webhook_url", "")
            if url:
                dispatcher.add(WebhookChannel(
                    url,
                    token=str(config.get("alert.webhook_token", "")),
                    timeout=float(config.get("alert.webhook_timeout", 5.0)),
                    min_severity=Severity(str(config.get("alert.min_severity", "low"))),
                ))
                for channel in dispatcher.channels:
                    if isinstance(channel, WebhookChannel):
                        channel.start()
    return dispatcher
