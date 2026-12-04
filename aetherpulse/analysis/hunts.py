"""Hunts - scheduled queries that watch the telemetry for you.

A *hunt* is a SQL statement that is executed on a schedule and that
raises an alert when it returns rows. This is the osquery "scheduled
query" idea, applied to a behavioural monitor, and it is the natural
home for the questions an analyst wants answered continuously:

* every process that connects to a known-bad address;
* every use of ``curl`` that is not in the approved script;
* every incident that mentions a technique from a watch list.

Hunts are stored in the same database as the telemetry, so a hunt
survives a restart and can be shared with the rest of the team as a
plain file. The hunt file format is deliberately simple and readable:

.. code-block:: yaml

    - name: curl outside the approved scripts
      description: any downloader that is not part of the deployment
      sql: >
        SELECT time, process, cmdline FROM signals
        WHERE category = 'process'
          AND (process = 'curl' OR process = 'wget')
          AND cmdline NOT LIKE '%/opt/deploy/%'
      severity: medium
      every: 300
      mitre: [T1105]
      enabled: true

The scheduler runs in the engine's main loop - there is no extra thread
and no extra process - and each hunt is rate limited by its own
interval, so a cheap hunt can run every minute and an expensive one
every hour without the engine noticing the difference.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Alert, Severity, Stage, now
from ..support import miniyaml

#: How often the scheduler wakes up.
TICK_SECONDS = 30.0


class HuntError(ValueError):
    """Raised when a hunt definition cannot be understood."""


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


@dataclass(slots=True)
class Hunt:
    """One scheduled query."""

    name: str
    sql: str
    description: str = ""
    severity: Severity = Severity.MEDIUM
    every: float = 300.0
    mitre: list[str] = field(default_factory=list)
    enabled: bool = True
    source: str = ""
    last_run: float = 0.0
    runs: int = 0
    hits: int = 0
    last_error: str = ""
    last_rows: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "sql": self.sql,
            "description": self.description,
            "severity": self.severity.value,
            "every": self.every,
            "mitre": list(self.mitre),
            "enabled": self.enabled,
            "source": self.source,
            "last_run": self.last_run,
            "runs": self.runs,
            "hits": self.hits,
            "last_error": self.last_error,
            "last_rows": self.last_rows,
        }


class HuntManager:
    """Owns the hunts and runs the ones that are due."""

    def __init__(self, query_engine: Any = None, *,
                 default_interval: float = 300.0) -> None:
        self.query_engine = query_engine
        self.default_interval = default_interval
        self.hunts: dict[str, Hunt] = {}
        self.last_tick: float = 0.0
        self.total_runs = 0
        self.total_hits = 0

    # -- loading -----------------------------------------------------------
    def load_file(self, path: str | Path) -> tuple[list[Hunt], list[str]]:
        """Read the hunts of one file."""
        file_path = Path(path).expanduser()
        errors: list[str] = []
        try:
            document = miniyaml.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, miniyaml.YamlError) as exc:
            return [], [f"{file_path}: {exc}"]
        hunts: list[Hunt] = []
        entries = document if isinstance(document, list) else [document]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            try:
                hunts.append(self._hunt_from(entry, str(file_path)))
            except HuntError as exc:
                errors.append(f"{file_path}: {exc}")
        return hunts, errors

    def load_directory(self, directory: str | Path) -> list[str]:
        """Read every hunt file of a directory."""
        root = Path(directory).expanduser()
        errors: list[str] = []
        if not root.exists():
            return errors
        for path in sorted(list(root.glob("*.yaml")) + list(root.glob("*.yml"))):
            hunts, file_errors = self.load_file(path)
            errors.extend(file_errors)
            for hunt in hunts:
                self.hunts[hunt.name] = hunt
        return errors

    def _hunt_from(self, entry: dict[str, Any], source: str) -> Hunt:
        name = str(entry.get("name", "") or "").strip()
        sql = str(entry.get("sql", "") or "").strip()
        if not name:
            raise HuntError("a hunt needs a 'name'")
        if not sql:
            raise HuntError(f"hunt '{name}' needs a 'sql' statement")
        severity_text = str(entry.get("severity", "medium") or "medium").lower()
        severity = {
            "informational": Severity.INFO, "info": Severity.INFO,
            "low": Severity.LOW, "medium": Severity.MEDIUM,
            "high": Severity.HIGH, "critical": Severity.CRITICAL,
        }.get(severity_text, Severity.MEDIUM)
        every = float(entry.get("every", self.default_interval) or self.default_interval)
        return Hunt(
            name=name,
            sql=sql,
            description=str(entry.get("description", "") or ""),
            severity=severity,
            every=max(every, 15.0),
            mitre=[technique.upper() for technique in _as_list(entry.get("mitre"))],
            enabled=bool(entry.get("enabled", True)),
            source=source,
        )

    def add(self, hunt: Hunt) -> None:
        self.hunts[hunt.name] = hunt

    # -- scheduling --------------------------------------------------------
    def due(self, moment: float | None = None) -> list[Hunt]:
        """The hunts that should run now."""
        stamp = moment if moment is not None else now()
        return [hunt for hunt in self.hunts.values()
                if hunt.enabled and (stamp - hunt.last_run) >= hunt.every]

    def tick(self, moment: float | None = None) -> list[Alert]:
        """Run the due hunts and return the alerts they produced."""
        stamp = moment if moment is not None else now()
        if stamp - self.last_tick < TICK_SECONDS:
            return []
        self.last_tick = stamp
        if self.query_engine is None:
            return []
        alerts: list[Alert] = []
        for hunt in self.due(stamp):
            hunt.last_run = stamp
            hunt.runs += 1
            self.total_runs += 1
            try:
                result = self.query_engine.run(hunt.sql)
            except Exception as exc:  # pragma: no cover - defensive
                hunt.last_error = str(exc)
                continue
            if result.error:
                hunt.last_error = result.error
                continue
            hunt.last_error = ""
            hunt.last_rows = len(result.rows)
            if not result.rows:
                continue
            hunt.hits += len(result.rows)
            self.total_hits += len(result.rows)
            alerts.append(self._alert_for(hunt, result))
        return alerts

    def _alert_for(self, hunt: Hunt, result: Any) -> Alert:
        rows = result.rows[:10]
        evidence = [{
            "kind": "hunt_query",
            "name": hunt.name,
            "selection": hunt.sql.strip(),
        }]
        for index, row in enumerate(rows):
            cells = ", ".join(
                f"{column}={value}" for column, value
                in zip(result.columns, row, strict=False) if value not in (None, "")
            )
            evidence.append({
                "kind": "hunt_row",
                "name": f"row {index + 1}",
                "selection": cells[:500],
            })
        return Alert(
            rule=f"hunt_{_slug(hunt.name)}",
            title=f"Hunt matched: {hunt.name}",
            description=(hunt.description or
                         f"The scheduled query '{hunt.name}' returned "
                         f"{len(result.rows)} row(s)."),
            severity=hunt.severity,
            ts=now(),
            stage=Stage.PATH,
            score=float(hunt.severity.rank) * 15.0,
            entities={"hunt": hunt.name, "rows": len(result.rows)},
            evidence=evidence,
            recommendation=("Review the rows returned by the hunt and "
                            "confirm whether the activity is expected."),
            mitre=list(hunt.mitre),
        )

    # -- reporting ---------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "hunts": [hunt.to_dict() for hunt in self.hunts.values()],
            "total_runs": self.total_runs,
            "total_hits": self.total_hits,
        }

    def summary(self) -> str:
        """A one-line summary for the run report."""
        if not self.hunts:
            return "no hunts configured"
        active = sum(1 for hunt in self.hunts.values() if hunt.enabled)
        return (f"{active}/{len(self.hunts)} active, "
                f"{self.total_runs} runs, {self.total_hits} matches")


def _slug(name: str) -> str:
    import re
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
