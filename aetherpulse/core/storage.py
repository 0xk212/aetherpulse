"""SQLite-backed store with bounded footprint.

The store keeps the engine stateless enough to survive restarts, but it is
deliberately capped: WAL mode, batched writes and size-based pruning so the
database never grows without limit on the monitored machine.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any


def stable_response_id(payload: dict[str, Any]) -> str:
    """The identity of a response record."""
    material = "|".join(str(payload.get(key, "")) for key in
                        ("ts", "playbook", "action", "target", "alert_id"))
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]

SCHEMA = """
CREATE TABLE IF NOT EXISTS signals (
    id            TEXT PRIMARY KEY,
    ts            REAL NOT NULL,
    collector     TEXT,
    host          TEXT,
    category      TEXT,
    action        TEXT,
    severity_hint TEXT,
    stage_hint    TEXT,
    entities      TEXT,
    attrs         TEXT,
    raw           TEXT
);
CREATE INDEX IF NOT EXISTS idx_signals_ts ON signals(ts);
CREATE INDEX IF NOT EXISTS idx_signals_cat ON signals(category, action);

CREATE TABLE IF NOT EXISTS alerts (
    id             TEXT PRIMARY KEY,
    ts             REAL NOT NULL,
    rule           TEXT,
    title          TEXT,
    description    TEXT,
    severity       TEXT,
    stage          TEXT,
    score          REAL,
    entities       TEXT,
    evidence       TEXT,
    recommendation TEXT,
    mitre          TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule);

CREATE TABLE IF NOT EXISTS incidents (
    id         TEXT PRIMARY KEY,
    first_seen REAL,
    last_seen  REAL,
    severity   TEXT,
    score      REAL,
    title      TEXT,
    summary    TEXT,
    status     TEXT,
    entities   TEXT,
    payload    TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(last_seen);

CREATE TABLE IF NOT EXISTS timeline (
    incident_id TEXT,
    ts          REAL,
    stage       TEXT,
    title       TEXT,
    description TEXT,
    actor       TEXT,
    entities    TEXT,
    evidence    TEXT,
    alert_refs  TEXT,
    ordinal     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_timeline_inc ON timeline(incident_id, ordinal);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS responses (
    id          TEXT PRIMARY KEY,
    ts          REAL NOT NULL,
    playbook    TEXT,
    action      TEXT,
    target      TEXT,
    status      TEXT,
    detail      TEXT,
    alert_id    TEXT,
    incident_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_responses_ts ON responses(ts);
"""


class Store:
    """Thread-safe SQLite wrapper."""

    def __init__(self, path: str | os.PathLike[str], *, retention_hours: float = 72.0,
                 max_db_mb: float = 128.0) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.retention_hours = retention_hours
        self.max_db_mb = max_db_mb
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=5.0)
        self._conn.row_factory = sqlite3.Row
        self._configure()

    # -- setup -------------------------------------------------------------
    def _configure(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA temp_store=MEMORY")
            self._conn.execute("PRAGMA cache_size=-2000")  # ~2 MB page cache
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
            finally:
                self._conn.close()

    # -- writes ------------------------------------------------------------
    def insert_signal(self, signal: Any, *, store_raw: bool = True) -> None:
        payload = signal.to_dict()
        if not store_raw:
            payload["raw"] = ""
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO signals "
                "(id, ts, collector, host, category, action, severity_hint, stage_hint, entities, attrs, raw) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    payload["id"], payload["ts"], payload["collector"], payload["host"],
                    payload["category"], payload["action"], payload["severity_hint"],
                    payload["stage_hint"],
                    json.dumps(payload["entities"], ensure_ascii=False),
                    json.dumps(payload["attrs"], ensure_ascii=False),
                    payload["raw"],
                ),
            )

    def insert_alert(self, alert: Any) -> None:
        payload = alert.to_dict()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO alerts "
                "(id, ts, rule, title, description, severity, stage, score, entities, evidence, recommendation, mitre) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    payload["id"], payload["ts"], payload["rule"], payload["title"],
                    payload["description"], payload["severity"], payload["stage"], payload["score"],
                    json.dumps(payload["entities"], ensure_ascii=False),
                    json.dumps(payload["evidence"], ensure_ascii=False),
                    payload["recommendation"],
                    json.dumps(payload["mitre"], ensure_ascii=False),
                ),
            )

    def upsert_incident(self, incident: Any) -> None:
        payload = incident.to_dict()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO incidents "
                "(id, first_seen, last_seen, severity, score, title, summary, status, entities, payload) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    payload["id"], payload["first_seen"], payload["last_seen"], payload["severity"],
                    payload["score"], payload["title"], payload["summary"], payload["status"],
                    json.dumps(payload["entities"], ensure_ascii=False),
                    json.dumps(payload, ensure_ascii=False),
                ),
            )
            self._conn.execute("DELETE FROM timeline WHERE incident_id=?", (payload["id"],))
            for ordinal, entry in enumerate(payload["timeline"]):
                self._conn.execute(
                    "INSERT INTO timeline "
                    "(incident_id, ts, stage, title, description, actor, entities, evidence, alert_refs, ordinal) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        payload["id"], entry["ts"], entry["stage"], entry["title"],
                        entry["description"], entry["actor"],
                        json.dumps(entry["entities"], ensure_ascii=False),
                        json.dumps(entry["evidence"], ensure_ascii=False),
                        json.dumps(entry["alert_refs"], ensure_ascii=False),
                        ordinal,
                    ),
                )

    def commit(self) -> None:
        with self._lock:
            self._conn.commit()

    def insert_response(self, record: Any) -> None:
        """Store what a response action did."""
        payload = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        identifier = stable_response_id(payload)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO responses "
                "(id, ts, playbook, action, target, status, detail, alert_id, incident_id) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    identifier, payload["ts"], payload["playbook"],
                    payload["action"], payload["target"], payload["status"],
                    payload["detail"], payload["alert_id"], payload["incident_id"],
                ),
            )

    # -- reads -------------------------------------------------------------
    def recent_responses(self, since: float = 0.0,
                         limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM responses WHERE ts >= ? ORDER BY ts DESC LIMIT ?",
                (since, limit)).fetchall()
        return [dict(row) for row in rows]
    def recent_alerts(self, since: float = 0.0, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts WHERE ts >= ? ORDER BY ts DESC LIMIT ?", (since, limit)
            ).fetchall()
        return [dict(row) for row in rows]

    def recent_signals(self, since: float = 0.0, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM signals WHERE ts >= ? ORDER BY ts DESC LIMIT ?", (since, limit)
            ).fetchall()
        return [dict(row) for row in rows]

    def list_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, first_seen, last_seen, severity, score, title, status "
                "FROM incidents ORDER BY last_seen DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM incidents WHERE id=?", (incident_id,)
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["payload"])

    def incident_timeline(self, incident_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM timeline WHERE incident_id=? ORDER BY ordinal", (incident_id,)
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            for key in ("entities", "evidence", "alert_refs"):
                try:
                    item[key] = json.loads(item[key]) if item[key] else ([] if key != "entities" else {})
                except (TypeError, json.JSONDecodeError):
                    item[key] = {}
            result.append(item)
        return result

    # -- maintenance -------------------------------------------------------
    def prune(self) -> dict[str, int]:
        """Enforce retention window and size cap. Returns rows removed."""
        removed = 0
        cutoff = time.time() - max(self.retention_hours, 1.0) * 3600.0
        with self._lock:
            for table in ("signals", "alerts"):
                cur = self._conn.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,))
                removed += cur.rowcount or 0
            self._conn.execute(
                "DELETE FROM timeline WHERE incident_id NOT IN (SELECT id FROM incidents)"
            )
            self._conn.execute(
                "DELETE FROM incidents WHERE last_seen < ?", (cutoff,)
            )
            self._conn.commit()

        # Size cap: trim oldest rows until under the limit.
        for _ in range(64):
            size_mb = self.size_mb()
            if size_mb <= self.max_db_mb:
                break
            with self._lock:
                cur = self._conn.execute(
                    "DELETE FROM signals WHERE id IN "
                    "(SELECT id FROM signals ORDER BY ts ASC LIMIT 2000)"
                )
                removed += cur.rowcount or 0
                if not cur.rowcount:
                    cur = self._conn.execute(
                        "DELETE FROM alerts WHERE id IN "
                        "(SELECT id FROM alerts ORDER BY ts ASC LIMIT 500)"
                    )
                    removed += cur.rowcount or 0
                    if not cur.rowcount:
                        break
                self._conn.commit()
        return {"removed": removed}

    def size_mb(self) -> float:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.path) + suffix)
            if candidate.exists():
                total += candidate.stat().st_size
        return total / (1024 * 1024)

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?,?)", (key, value)
            )

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def iter_signals(self, since: float = 0.0) -> Iterator[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM signals WHERE ts >= ? ORDER BY ts ASC", (since,)
            ).fetchall()
        for row in rows:
            yield dict(row)
