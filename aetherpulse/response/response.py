"""Response playbooks: what to do when a rule fires.

AetherPulse observes; a response is the one place where the engine
changes something. That makes the design deliberately conservative,
and it borrows the parts of Wazuh's active response that work:

* **The action is declared by the rule, not by the code.** A playbook
  says "when this rule fires, do these things", and the engine holds
  no hard-coded reaction to any detection.
* **The debouncing is explicit.** A playbook fires once per window,
  not once per alert: a storm of alerts must not become a storm of
  actions.
* **The effect can be undone.** An action that can be reversed says
  how, and the record of what was done is part of the evidence.

And it adds the parts that a monitoring agent on someone else's
machine needs:

* **Nothing happens by default.** The tier is off until the analyst
  asks for it.
* **An action that cannot work says so.** A privileged action without
  the privilege is refused with a reason - never silently skipped.
* **Every action is recorded**, with its target and its result.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import signal
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from ..core.models import Alert, Incident, Severity, Stage, TimelineEntry, now


class ResponseMode(str, Enum):
    """How aggressive automated response is allowed to be."""
    ALERT_ONLY = "alert-only"   # never change the host
    DRY_RUN = "dry-run"         # compute actions, record them, do not apply
    ENFORCE = "enforce"         # apply actions under policy guards



#: The severities, from the least to the most serious.
_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

#: The actions this engine knows. A playbook that names another one is
#: reported as an error rather than ignored.
KNOWN_ACTIONS = (
    "annotate",
    "tag",
    "collect_evidence",
    "isolate_process",
    "quarantine",
    "notify",
)


class ResponseError(Exception):
    """A playbook that cannot be used."""


@dataclass(slots=True)
class ResponseAction:
    """One action of a playbook."""

    action: str
    options: dict[str, Any] = field(default_factory=dict)

    def option(self, name: str, default: Any = None) -> Any:
        return self.options.get(name, default)


@dataclass(slots=True)
class Playbook:
    """A declaration: when this happens, do these things."""

    name: str
    description: str = ""
    rules: tuple[str, ...] = ()
    severities: tuple[str, ...] = ()
    actions: list[ResponseAction] = field(default_factory=list)
    #: How long the playbook waits before it fires again, in seconds.
    cooldown: float = 300.0
    #: How many times the playbook may fire in an hour.
    max_per_hour: int = 12
    #: The key that has to change for the playbook to fire again. The
    #: default is the rule and the target, so a storm of alerts about
    #: the same process does not become a storm of actions.
    expect: str = ""

    def matches(self, alert: Alert) -> bool:
        """Whether this playbook applies to an alert."""
        if self.rules and alert.rule not in self.rules:
            return False
        if self.severities:
            current = str(getattr(alert.severity, "value", alert.severity))
            if current not in self.severities:
                return False
        return True

    def key(self, alert: Alert) -> str:
        """The identity of the thing this playbook acts on."""
        if self.expect:
            value = str(alert.entities.get(self.expect, ""))
            if value:
                return f"{self.name}:{self.expect}={value}"
        entities = alert.entities
        target = str(entities.get("pid", "") or entities.get("src_ip", "")
                     or entities.get("dst_ip", "") or entities.get("host", ""))
        return f"{self.name}:{alert.rule}:{target}"


def parse_playbooks(document: Any) -> tuple[list[Playbook], list[str]]:
    """Read the playbooks of a configuration document.

    The document is the ``response`` section of the configuration, with
    a ``playbook`` list. A playbook that cannot be understood is
    reported - a broken playbook that silently does nothing is the
    worst kind of broken.
    """
    playbooks: list[Playbook] = []
    errors: list[str] = []
    entries = document.get("playbook", []) if isinstance(document, dict) else []
    if isinstance(entries, dict):
        entries = [entries]
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"playbook #{index + 1} is not a table")
            continue
        name = str(entry.get("name", "") or "").strip()
        if not name:
            errors.append(f"playbook #{index + 1} has no name")
            continue
        rules = entry.get("rules", []) or []
        if isinstance(rules, str):
            rules = [rules]
        severities = entry.get("severity", entry.get("severities", [])) or []
        if isinstance(severities, str):
            severities = [severities]
        actions: list[ResponseAction] = []
        raw_actions = entry.get("actions", []) or []
        if isinstance(raw_actions, dict):
            raw_actions = [raw_actions]
        action_errors = 0
        for raw in raw_actions:
            if not isinstance(raw, dict):
                errors.append(f"playbook '{name}' has an action that is not a table")
                action_errors += 1
                continue
            action = str(raw.get("action", "") or "").strip()
            if not action:
                errors.append(f"playbook '{name}' has an action without a name")
                action_errors += 1
                continue
            if action not in KNOWN_ACTIONS:
                errors.append(
                    f"playbook '{name}' names the unknown action '{action}' "
                    f"(known: {', '.join(KNOWN_ACTIONS)})")
                action_errors += 1
                continue
            options = {key: value for key, value in raw.items() if key != "action"}
            actions.append(ResponseAction(action=action, options=options))
        if not actions:
            if not action_errors:
                errors.append(f"playbook '{name}' has no usable action")
            continue
        playbooks.append(Playbook(
            name=name,
            description=str(entry.get("description", "") or ""),
            rules=tuple(str(rule) for rule in rules),
            severities=tuple(str(value).lower() for value in severities),
            actions=actions,
            cooldown=float(entry.get("cooldown", 300.0)),
            max_per_hour=int(entry.get("max_per_hour", 12)),
            expect=str(entry.get("expect", "") or ""),
        ))
    return playbooks, errors


@dataclass(slots=True)
class ResponseRecord:
    """What an action did."""

    ts: float
    playbook: str
    action: str
    target: str = ""
    status: str = "ok"
    detail: str = ""
    alert_id: str = ""
    incident_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "playbook": self.playbook,
            "action": self.action,
            "target": self.target,
            "status": self.status,
            "detail": self.detail,
            "alert_id": self.alert_id,
            "incident_id": self.incident_id,
        }


class ResponseManager:
    """Runs the playbooks when an alert fires.

    The manager is deliberately hard to make do something dangerous by
    accident: everything is off by default, every action is bounded,
    and every action leaves a record.
    """

    def __init__(self, config: Any = None, *,
                 output: Callable[[str], None] | None = None,
                 data_dir: str | Path = "",
                 dispatcher: Any = None,
                 inspector: Any = None) -> None:
        self.config = config
        self.output = output or (lambda line: None)
        self.data_dir = Path(str(data_dir)).expanduser() if data_dir else None
        self.dispatcher = dispatcher
        self.inspector = inspector
        self.playbooks: list[Playbook] = []
        self.errors: list[str] = []
        self.records: list[ResponseRecord] = []
        self._fired: dict[str, float] = {}
        self._counts: dict[str, list[float]] = {}
        self._timers: list[threading.Timer] = []
        self._lock = threading.RLock()

    # -- setup --------------------------------------------------------------
    def enabled(self) -> bool:
        if self.config is None:
            return False
        return bool(self.config.get("response.enabled", False))

    def dry_run(self) -> bool:
        if self.config is None:
            return True
        mode = str(self.config.get("response.mode", "alert-only")).lower()
        if mode in {"alert-only", "dry-run"}:
            return True
        return bool(self.config.get("response.dry_run", True))

    def load(self, document: Any) -> None:
        """Read the playbooks of a configuration document."""
        self.playbooks, self.errors = parse_playbooks(document)
        for error in self.errors:
            self.output(f"[!] response playbook skipped - {error}")
        if self.playbooks:
            self.output(f"[+] response playbooks loaded: {len(self.playbooks)}")

    def set_playbooks(self, playbooks: Iterable[Playbook]) -> None:
        self.playbooks = list(playbooks)

    # -- the gates ----------------------------------------------------------
    def _may_fire(self, playbook: Playbook, alert: Alert) -> tuple[bool, str]:
        """Whether a playbook may fire now, and why not."""
        if not self.enabled():
            return False, "the response tier is disabled"
        now_moment = time.monotonic()
        key = playbook.key(alert)
        with self._lock:
            last = self._fired.get(key)
            if last is not None and now_moment - last < playbook.cooldown:
                return False, (f"the cooldown of {playbook.cooldown:.0f}s has "
                               "not expired")
            moments = self._counts.setdefault(key, [])
            while moments and now_moment - moments[0] > 3600.0:
                moments.pop(0)
            if len(moments) >= playbook.max_per_hour:
                return False, (f"the limit of {playbook.max_per_hour} "
                               "firings an hour has been reached")
        return True, ""

    def _record(self, record: ResponseRecord) -> None:
        with self._lock:
            self.records.append(record)
            if len(self.records) > 500:
                self.records.pop(0)

    # -- the actions --------------------------------------------------------
    def run(self, alert: Alert, incident: Incident | None = None) -> list[ResponseRecord]:
        """Run the playbooks that apply to an alert."""
        if not self.enabled():
            return []
        done: list[ResponseRecord] = []
        for playbook in self.playbooks:
            if not playbook.matches(alert):
                continue
            allowed, reason = self._may_fire(playbook, alert)
            if not allowed:
                self._record(ResponseRecord(
                    ts=now(), playbook=playbook.name, action="",
                    status="skipped", detail=reason, alert_id=alert.id,
                    incident_id=incident.id if incident else ""))
                continue
            with self._lock:
                self._fired[playbook.key(alert)] = time.monotonic()
                self._counts.setdefault(playbook.key(alert), []).append(
                    time.monotonic())
            for action in playbook.actions:
                record = self._perform(playbook, action, alert, incident)
                self._record(record)
                done.append(record)
        return done

    def _perform(self, playbook: Playbook, action: ResponseAction,
                 alert: Alert, incident: Incident | None) -> ResponseRecord:
        record = ResponseRecord(ts=now(), playbook=playbook.name,
                                action=action.action, alert_id=alert.id,
                                incident_id=incident.id if incident else "")
        if self.dry_run():
            # The dry run changes nothing at all: the action is only
            # described, so that the analyst can see what it *would*
            # do before letting it near the host.
            record.status = "dry-run"
            record.detail = self._describe(action, alert)
            record.target = self._target_of(action, alert, incident)
            return record
        try:
            if action.action == "annotate":
                record.detail = self._annotate(action, alert, incident)
                record.target = incident.id if incident else alert.id
            elif action.action == "tag":
                record.detail = self._tag(action, alert, incident)
                record.target = incident.id if incident else alert.id
            elif action.action == "collect_evidence":
                record.detail, record.target = self._collect(action, alert)
            elif action.action == "isolate_process":
                record.detail, record.target = self._isolate(action, alert)
            elif action.action == "quarantine":
                record.detail, record.target = self._quarantine(action, alert)
            elif action.action == "notify":
                record.detail = self._notify(action, alert)
                record.target = alert.rule
            else:  # pragma: no cover - guarded by the parser
                record.status = "refused"
                record.detail = f"unknown action '{action.action}'"
        except PermissionError as exc:
            record.status = "refused"
            record.detail = f"no privilege: {exc}"
        except OSError as exc:
            record.status = "failed"
            record.detail = str(exc)
        except Exception as exc:  # pragma: no cover - defensive
            record.status = "failed"
            record.detail = f"{type(exc).__name__}: {exc}"
        return record

    # -- the dry run --------------------------------------------------------
    def _describe(self, action: ResponseAction, alert: Alert) -> str:
        """What the action would do, in words."""
        if action.action == "annotate":
            return f"would have annotated the incident with '{playbook_note(action)}'"
        if action.action == "tag":
            tag = str(action.option("tag", "") or "")
            return f"would have tagged the incident '{tag}'"
        if action.action == "collect_evidence":
            pid = self._pid_of(alert)
            exe = str(alert.entities.get("exe", "") or "")
            where = f"the process {pid}" if pid else (f"'{exe}'" if exe else "the alert")
            return f"would have collected the evidence of {where}"
        if action.action == "isolate_process":
            pid = self._pid_of(alert)
            if pid <= 0:
                return "the alert has no process to isolate"
            if pid == os.getpid():
                return f"would have refused to isolate the engine itself ({pid})"
            uid = self._uid_of(pid)
            if uid is None:
                return f"the process {pid} is already gone"
            if uid != os.getuid():
                return (f"would have refused to isolate the process {pid}: it "
                        f"belongs to uid {uid} and this engine runs as "
                        f"{os.getuid()}")
            name = str(action.option("signal", "SIGTERM") or "SIGTERM").upper()
            return f"would have sent {name} to the process {pid}"
        if action.action == "quarantine":
            path = str(action.option("path", "") or alert.entities.get("exe", "") or "")
            if not path:
                return "the alert has no file to quarantine"
            return f"would have moved '{path}' into the quarantine directory"
        if action.action == "notify":
            message = str(action.option("message", "") or
                          f"[{alert.severity.value}] {alert.rule}: {alert.title}")
            return f"would have sent the notification '{message}'"
        return f"would have run the action '{action.action}'"

    @staticmethod
    def _target_of(action: ResponseAction, alert: Alert,
                   incident: Incident | None) -> str:
        if action.action in ("annotate", "tag"):
            return incident.id if incident else alert.id
        if action.action == "isolate_process":
            return str(alert.entities.get("pid", "") or "")
        if action.action == "quarantine":
            return str(action.option("path", "") or alert.entities.get("exe", "") or "")
        if action.action == "notify":
            return alert.rule
        return ""

    @staticmethod
    def _pid_of(alert: Alert) -> int:
        try:
            return int(alert.entities.get("pid") or 0)
        except (TypeError, ValueError):
            return 0

    # -- the individual actions --------------------------------------------
    def _annotate(self, action: ResponseAction, alert: Alert,
                  incident: Incident | None) -> str:
        note = str(action.option("note", "") or "")
        if not note:
            note = f"{playbook_note(action)}"
        if incident is None:
            return "no incident to annotate"
        entry = TimelineEntry(
            ts=now(),
            stage=Stage.CONTEXT,
            title="Analyst note",
            description=note,
            actor=str(action.option("actor", "response") or "response"),
            entities={"alert": alert.id, "rule": alert.rule},
            evidence=[{"kind": "response", "name": "annotate",
                       "selection": note}],
            alert_refs=[alert.id],
        )
        incident.timeline.append(entry)
        return note

    def _tag(self, action: ResponseAction, alert: Alert,
             incident: Incident | None) -> str:
        tag = str(action.option("tag", "") or "").strip()
        if not tag:
            return "no tag was given"
        if incident is None:
            return "no incident to tag"
        tags = list(incident.entities.get("tags", []) or [])
        if tag not in tags:
            tags.append(tag)
        incident.entities["tags"] = tags
        return f"tagged '{tag}'"

    def _collect(self, action: ResponseAction, alert: Alert) -> tuple[str, str]:
        """Collect a snapshot of what the alert is about."""
        pid = alert.entities.get("pid")
        details: list[str] = []
        target = ""
        try:
            pid = int(pid) if pid else 0
        except (TypeError, ValueError):
            pid = 0
        if pid > 0 and self.inspector is not None:
            try:
                report = self.inspector.inspect(pid, host=str(alert.entities.get("host", "localhost")))
            except Exception as exc:  # pragma: no cover - defensive
                details.append(f"inspection failed: {exc}")
            else:
                if report.ok:
                    details.append(f"process: {report.process} ({report.cmdline[:120]})")
                    details.append(f"findings: {len(report.findings)}")
                    target = str(pid)
        exe = str(alert.entities.get("exe", "") or "")
        if exe:
            digest = self._digest(exe)
            if digest:
                details.append(f"sha256({exe}): {digest}")
                target = target or exe
        if not details:
            return "nothing to collect", target
        return "; ".join(details), target

    @staticmethod
    def _digest(path: str) -> str:
        try:
            digest = hashlib.sha256()
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        except OSError:
            return ""

    def _isolate(self, action: ResponseAction, alert: Alert) -> tuple[str, str]:
        """Stop a process - but only one this engine is allowed to stop."""
        pid = alert.entities.get("pid")
        try:
            pid = int(pid) if pid else 0
        except (TypeError, ValueError):
            pid = 0
        if pid <= 0:
            return "the alert has no process to isolate", ""
        if pid == os.getpid():
            return "refusing to isolate the engine itself", str(pid)
        uid = self._uid_of(pid)
        if uid is None:
            return f"the process {pid} is already gone", ""
        if uid != os.getuid():
            return (f"the process {pid} belongs to uid {uid} and this engine "
                    f"runs as {os.getuid()}", str(pid))
        name = str(action.option("signal", "SIGTERM") or "SIGTERM").upper()
        number = getattr(signal, name, None)
        if number is None:
            return f"unknown signal '{name}'", str(pid)
        try:
            os.kill(pid, number)
        except OSError as exc:
            return f"could not signal {pid}: {exc}", str(pid)
        escalate = float(action.option("escalate", 0.0) or 0.0)
        if escalate > 0:
            self._escalate(pid, escalate)
        return f"sent {name} to {pid}", str(pid)

    def _escalate(self, pid: int, delay: float) -> None:
        """Kill a process that did not go away."""
        timer = threading.Timer(delay, self._kill, args=(pid,))
        timer.daemon = True
        with self._lock:
            self._timers.append(timer)
        timer.start()

    def _kill(self, pid: int) -> None:
        try:
            os.kill(pid, signal.SIGKILL)
            self.output(f"[+] response: killed the process {pid}")
        except OSError:
            pass

    @staticmethod
    def _uid_of(pid: int) -> int | None:
        try:
            with open(f"/proc/{pid}/status", encoding="utf-8",
                      errors="replace") as handle:
                for line in handle:
                    if line.startswith("Uid:"):
                        return int(line.split()[1])
        except (OSError, ValueError, IndexError):
            return None
        return None

    def _quarantine(self, action: ResponseAction, alert: Alert) -> tuple[str, str]:
        """Move a file out of the way."""
        path = str(action.option("path", "") or alert.entities.get("exe", "") or "")
        if not path:
            return "the alert has no file to quarantine", ""
        source = Path(path)
        if not source.is_file():
            return f"{source} is not a file", ""
        directory = self.config.get("response.quarantine_dir", "") if self.config else ""
        if not directory:
            if not self.data_dir:
                return "no quarantine directory is configured", ""
            directory = str(self.data_dir / "quarantine")
        target_dir = Path(str(directory)).expanduser()
        target_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        target = target_dir / f"{stamp}-{source.name}"
        shutil.move(str(source), str(target))
        try:
            os.chmod(str(target), 0o600)
        except OSError:
            pass
        return f"moved to {target}", str(target)

    def _notify(self, action: ResponseAction, alert: Alert) -> str:
        if self.dispatcher is None:
            return "no dispatcher is configured"
        message = str(action.option("message", "") or
                      f"[{alert.severity.value}] {alert.rule}: {alert.title}")
        try:
            self.dispatcher.alert(alert)
        except Exception as exc:  # pragma: no cover - defensive
            return f"the notification failed: {exc}"
        return message

    # -- the record ---------------------------------------------------------
    def stop(self) -> None:
        """Cancel the pending escalations."""
        with self._lock:
            timers = list(self._timers)
            self._timers.clear()
        for timer in timers:
            timer.cancel()


def playbook_note(action: ResponseAction) -> str:
    """The default note of an annotation."""
    return str(action.option("note", "") or "the playbook fired")
