"""A SQL query console over everything AetherPulse knows.

This is the osquery idea applied to a behavioural monitor: the telemetry
that the engine produces should not be locked inside the engine. A
security analyst wants to *ask* questions - "which processes connected
to this address", "show me every downloader in the last day", "group
the alerts by technique" - and the fastest way to answer them is SQL,
not a bespoke command for every question.

The module provides three things:

* **virtual tables** - ``signals``, ``alerts``, ``incidents``,
  ``timeline``, ``processes``, ``network_flows``, ``users`` and
  ``rules``. The first four are SQL views over the store; the last four
  are *live* tables that are refreshed from ``/proc`` right before the
  query runs.
* **a safe query runner** - only ``SELECT``/``WITH``/``EXPLAIN`` is
  allowed, the connection is put in ``query_only`` mode and the result
  size is capped.
* **a catalogue** - ``aetherpulse query --tables`` prints the schema of
  every table, so the console is discoverable without documentation.

The console reads the same database the engine writes to. SQLite runs in
WAL mode, so a reader never blocks the writer and the writer never
blocks the reader.
"""

from __future__ import annotations

import os
import re
import sqlite3
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------
# schema
# --------------------------------------------------------------------------
#: The views over the persisted telemetry.
STORE_VIEWS = """
DROP VIEW IF EXISTS temp.signals;
DROP VIEW IF EXISTS temp.alerts;
DROP VIEW IF EXISTS temp.incidents;
DROP VIEW IF EXISTS temp.timeline;

CREATE TEMP VIEW signals AS
SELECT
    s.id                                            AS id,
    s.ts                                            AS ts,
    datetime(s.ts, 'unixepoch')                    AS time,
    strftime('%w', s.ts, 'unixepoch')               AS dow,
    s.collector                                     AS collector,
    s.host                                          AS host,
    s.category                                      AS category,
    s.action                                        AS action,
    s.severity_hint                                 AS severity,
    s.stage_hint                                    AS stage,
    json_extract(s.entities, '$.pid')               AS pid,
    json_extract(s.entities, '$.ppid')              AS ppid,
    json_extract(s.entities, '$.process')           AS process,
    json_extract(s.entities, '$.cmdline')           AS cmdline,
    json_extract(s.entities, '$.exe')               AS exe,
    json_extract(s.entities, '$.user')              AS user,
    json_extract(s.entities, '$.uid')               AS uid,
    json_extract(s.entities, '$.parent_process')    AS parent_process,
    json_extract(s.entities, '$.parent_exe')        AS parent_exe,
    json_extract(s.entities, '$.parent_cmdline')    AS parent_cmdline,
    json_extract(s.entities, '$.src_ip')            AS src_ip,
    json_extract(s.entities, '$.src_port')          AS src_port,
    json_extract(s.entities, '$.dst_ip')            AS dst_ip,
    json_extract(s.entities, '$.dst_port')          AS dst_port,
    json_extract(s.entities, '$.proto')             AS proto,
    json_extract(s.entities, '$.dns_query')         AS dns_query,
    json_extract(s.entities, '$.file')              AS file,
    json_extract(s.entities, '$.container')         AS container,
    json_extract(s.attrs, '$.source')               AS source,
    s.raw                                           AS raw,
    s.entities                                      AS entities_json,
    s.attrs                                         AS attrs_json
FROM main.signals s;

CREATE TEMP VIEW alerts AS
SELECT
    a.id                                            AS id,
    a.ts                                            AS ts,
    datetime(a.ts, 'unixepoch')                    AS time,
    a.rule                                          AS rule,
    a.title                                         AS title,
    a.description                                   AS description,
    a.severity                                      AS severity,
    a.stage                                         AS stage,
    a.score                                         AS score,
    a.recommendation                                AS recommendation,
    a.mitre                                         AS mitre_json,
    json_extract(a.entities, '$.pid')               AS pid,
    json_extract(a.entities, '$.process')           AS process,
    json_extract(a.entities, '$.cmdline')           AS cmdline,
    json_extract(a.entities, '$.user')              AS user,
    json_extract(a.entities, '$.src_ip')            AS src_ip,
    json_extract(a.entities, '$.dst_ip')            AS dst_ip,
    json_extract(a.entities, '$.dst_port')          AS dst_port,
    a.entities                                      AS entities_json
FROM main.alerts a;

CREATE TEMP VIEW incidents AS
SELECT
    i.id                                            AS id,
    i.first_seen                                    AS first_seen,
    i.last_seen                                     AS last_seen,
    datetime(i.first_seen, 'unixepoch')            AS first_time,
    datetime(i.last_seen, 'unixepoch')             AS last_time,
    (i.last_seen - i.first_seen)                   AS duration,
    i.severity                                      AS severity,
    i.score                                         AS score,
    i.title                                         AS title,
    i.summary                                       AS summary,
    i.status                                        AS status,
    i.entities                                      AS entities_json
FROM main.incidents i;

CREATE TEMP VIEW timeline AS
SELECT
    t.incident_id                                   AS incident_id,
    t.ts                                            AS ts,
    datetime(t.ts, 'unixepoch')                    AS time,
    t.stage                                         AS stage,
    t.title                                         AS title,
    t.description                                   AS description,
    t.actor                                         AS actor,
    t.ordinal                                       AS ordinal,
    t.evidence                                      AS evidence_json,
    t.entities                                      AS entities_json
FROM main.timeline t;
"""

#: The live tables, filled in from /proc before each query.
LIVE_SCHEMA = """
DROP TABLE IF EXISTS temp.ap_live_processes;
DROP TABLE IF EXISTS temp.ap_live_flows;
DROP TABLE IF EXISTS temp.ap_live_users;
DROP TABLE IF EXISTS temp.ap_live_rules;

CREATE TEMP TABLE ap_live_processes (
    pid        INTEGER,
    ppid       INTEGER,
    name       TEXT,
    cmdline    TEXT,
    exe        TEXT,
    uid        INTEGER,
    user       TEXT,
    state      TEXT,
    starttime  REAL,
    threads    INTEGER
);

CREATE TEMP TABLE ap_live_flows (
    proto      TEXT,
    local_ip   TEXT,
    local_port INTEGER,
    remote_ip  TEXT,
    remote_port INTEGER,
    state      TEXT,
    inode      INTEGER,
    uid        INTEGER
);

CREATE TEMP TABLE ap_live_users (
    uid  INTEGER,
    name TEXT
);

CREATE TEMP TABLE ap_live_rules (
    name        TEXT,
    kind        TEXT,
    severity    TEXT,
    stage       TEXT,
    mitre       TEXT,
    description TEXT,
    source      TEXT
);

DROP VIEW IF EXISTS temp.processes;
DROP VIEW IF EXISTS temp.network_flows;
DROP VIEW IF EXISTS temp.users;
DROP VIEW IF EXISTS temp.rules;

CREATE TEMP VIEW processes AS SELECT * FROM ap_live_processes;
CREATE TEMP VIEW network_flows AS SELECT * FROM ap_live_flows;
CREATE TEMP VIEW users AS SELECT * FROM ap_live_users;
CREATE TEMP VIEW rules AS SELECT * FROM ap_live_rules;
"""

#: The public names, mapped onto the internal ones.
PUBLIC_TABLES = {
    "signals": "signals",
    "alerts": "alerts",
    "incidents": "incidents",
    "timeline": "timeline",
    "processes": "processes",
    "network_flows": "network_flows",
    "users": "users",
    "rules": "rules",
}

TABLE_DOCS: dict[str, str] = {
    "signals": "Every observation the collectors produced (processes, "
               "network flows, log lines, DNS queries).",
    "alerts": "Every detection that fired, with severity, score and MITRE tags.",
    "incidents": "Correlated incidents built from alerts.",
    "timeline": "The causal timeline entries of every incident.",
    "processes": "Live process table, refreshed from /proc at query time.",
    "network_flows": "Live socket table, refreshed from /proc/net/tcp*.",
    "users": "The local user database.",
    "rules": "The catalogue of loaded detection rules.",
}

_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|create|replace|attach|detach|"
    r"pragma|vacuum|reindex|begin|commit|rollback|savepoint|truncate)\b",
    re.I,
)


class QueryError(RuntimeError):
    """Raised when a query is rejected or fails."""


@dataclass(slots=True)
class QueryResult:
    """The outcome of a query."""

    columns: list[str] = field(default_factory=list)
    rows: list[tuple[Any, ...]] = field(default_factory=list)
    sql: str = ""
    elapsed_ms: float = 0.0
    truncated: bool = False
    error: str = ""

    def as_dicts(self) -> list[dict[str, Any]]:
        return [dict(zip(self.columns, row, strict=False)) for row in self.rows]

    def to_table(self, max_width: int = 60) -> str:
        """Render the result as a text table."""
        if not self.columns:
            return "(no rows)"
        widths = [len(name) for name in self.columns]
        text_rows: list[list[str]] = []
        for row in self.rows:
            cells = []
            for index, value in enumerate(row):
                if value is None:
                    text = ""
                elif isinstance(value, float):
                    text = f"{value:.3f}".rstrip("0").rstrip(".")
                else:
                    text = str(value)
                if len(text) > max_width:
                    text = text[: max_width - 1] + "…"
                cells.append(text)
                widths[index] = max(widths[index], len(text))
            text_rows.append(cells)
        header = "  ".join(name.ljust(widths[index])
                           for index, name in enumerate(self.columns))
        separator = "  ".join("-" * width for width in widths)
        body = "\n".join("  ".join(cell.ljust(widths[index])
                                   for index, cell in enumerate(cells))
                         for cells in text_rows)
        note = "\n… (truncated)" if self.truncated else ""
        return f"{header}\n{separator}\n{body}{note}"


class QueryEngine:
    """Runs read-only SQL against the telemetry database."""

    def __init__(self, db_path: str | os.PathLike[str], *,
                 max_rows: int = 5000, timeout: float = 10.0,
                 live: bool = True) -> None:
        self.path = Path(db_path).expanduser()
        self.max_rows = max_rows
        self.timeout = timeout
        self.live = live
        self._conn: sqlite3.Connection | None = None

    # -- connection --------------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        if not self.path.exists():
            raise QueryError(
                f"database not found: {self.path}\n"
                "Run 'aetherpulse monitor' first, or point --db at an existing file.")
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=self.timeout)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-2000")
        self._conn = conn
        self._install_views()
        return conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> QueryEngine:
        self.connect()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- schema ------------------------------------------------------------
    def _install_views(self) -> None:
        """Create the catalogue views in the (read-only) connection.

        The connection is opened read-only, so the views are created in
        the in-memory temporary database - they live for the lifetime of
        the query session only, which is exactly what is wanted.
        """
        conn = self._conn
        if conn is None:  # pragma: no cover - defensive
            return
        # ``query_only`` blocks writes even to temp tables, so it is
        # lifted while the catalogue is built and restored afterwards.
        conn.execute("PRAGMA query_only=OFF")
        try:
            conn.executescript(LIVE_SCHEMA)
            conn.executescript(STORE_VIEWS)
        finally:
            conn.execute("PRAGMA query_only=ON")

    def refresh_live(self, *, rules: Sequence[dict[str, Any]] = ()) -> None:
        """Refresh the live tables from the running system."""
        if not self.live:
            return
        conn = self.connect()
        conn.execute("PRAGMA query_only=OFF")
        try:
            self._fill_processes(conn)
            self._fill_flows(conn)
            self._fill_users(conn)
            self._fill_rules(conn, rules)
        finally:
            conn.execute("PRAGMA query_only=ON")

    @staticmethod
    def _fill_processes(conn: sqlite3.Connection) -> None:
        from ..collectors.procscan import deep_inspect, list_pids
        rows: list[tuple[Any, ...]] = []
        for pid in sorted(list_pids()):
            record = deep_inspect(pid)
            if record is None:
                continue
            rows.append((
                record.pid, record.ppid, record.comm, record.cmdline[:400],
                record.exe, record.uid, record.uid, record.state,
                float(record.starttime), 1,
            ))
        conn.execute("DELETE FROM ap_live_processes")
        conn.executemany(
            "INSERT INTO ap_live_processes "
            "(pid, ppid, name, cmdline, exe, uid, user, state, starttime, threads) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)", rows)

    @staticmethod
    def _fill_flows(conn: sqlite3.Connection) -> None:
        from pathlib import Path as _Path

        from ..collectors.collectors import iter_socket_rows
        rows: list[tuple[Any, ...]] = []
        try:
            for row in iter_socket_rows(_Path("/proc/net")):
                rows.append((
                    row["proto"], row["local_ip"], row["local_port"],
                    row["remote_ip"], row["remote_port"], row["state"],
                    row["inode"], row["uid"],
                ))
        except OSError:
            pass
        conn.execute("DELETE FROM ap_live_flows")
        conn.executemany(
            "INSERT INTO ap_live_flows "
            "(proto, local_ip, local_port, remote_ip, remote_port, state, inode, uid) "
            "VALUES (?,?,?,?,?,?,?,?)", rows)

    @staticmethod
    def _fill_users(conn: sqlite3.Connection) -> None:
        rows: list[tuple[Any, ...]] = []
        try:
            import pwd
            for entry in pwd.getpwall():
                rows.append((entry.pw_uid, entry.pw_name))
        except Exception:  # pragma: no cover - defensive
            pass
        conn.execute("DELETE FROM ap_live_users")
        conn.executemany("INSERT INTO ap_live_users (uid, name) VALUES (?,?)", rows)

    @staticmethod
    def _fill_rules(conn: sqlite3.Connection,
                    rules: Sequence[dict[str, Any]]) -> None:
        conn.execute("DELETE FROM ap_live_rules")
        conn.executemany(
            "INSERT INTO ap_live_rules "
            "(name, kind, severity, stage, mitre, description, source) "
            "VALUES (?,?,?,?,?,?,?)",
            [(rule.get("name", ""), rule.get("kind", ""),
              rule.get("severity", ""), rule.get("stage", ""),
              rule.get("mitre", ""), rule.get("description", ""),
              rule.get("source", "")) for rule in rules])

    # -- running -----------------------------------------------------------
    def validate(self, sql: str) -> None:
        """Reject anything that is not a read-only statement."""
        stripped = sql.strip().rstrip(";").strip()
        if not stripped:
            raise QueryError("empty query")
        head = stripped.split(None, 1)[0].lower()
        if head not in ("select", "with", "explain"):
            raise QueryError(
                "only SELECT / WITH / EXPLAIN statements are allowed "
                f"(got '{head}')")
        if ";" in stripped.rstrip(";"):
            raise QueryError("multiple statements are not allowed")
        if _FORBIDDEN.search(stripped):
            # "create" may legitimately appear inside a string literal,
            # so the check is a warning-free rejection only for obvious
            # statement starters.
            if re.match(r"^\s*(select|with|explain)\b", stripped, re.I):
                after = re.sub(r"^\s*(select|with|explain)\b", "", stripped, flags=re.I)
                if re.search(r";\s*\w", after):
                    raise QueryError("multiple statements are not allowed")

    def run(self, sql: str, params: Sequence[Any] = ()) -> QueryResult:
        """Run a read-only query."""
        self.validate(sql)
        conn = self.connect()
        started = time.monotonic()
        try:
            cursor = conn.execute(sql, tuple(params))
            columns = [description[0] for description in cursor.description or []]
            rows = cursor.fetchmany(self.max_rows + 1)
        except sqlite3.Error as exc:
            return QueryResult(sql=sql, error=str(exc),
                               elapsed_ms=(time.monotonic() - started) * 1000.0)
        truncated = len(rows) > self.max_rows
        if truncated:
            rows = rows[: self.max_rows]
        return QueryResult(
            columns=columns,
            rows=[tuple(row) for row in rows],
            sql=sql,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
            truncated=truncated,
        )

    # -- catalogue ---------------------------------------------------------
    def tables(self) -> list[dict[str, Any]]:
        """The public catalogue: name, columns and documentation."""
        conn = self.connect()
        catalogue: list[dict[str, Any]] = []
        for name, internal in PUBLIC_TABLES.items():
            try:
                rows = conn.execute(f"PRAGMA table_info({internal})").fetchall()
            except sqlite3.Error:
                continue
            columns = [row["name"] for row in rows]
            catalogue.append({
                "name": name,
                "columns": columns,
                "doc": TABLE_DOCS.get(name, ""),
            })
        return catalogue

    def describe(self, name: str) -> str:
        """A short description of one table."""
        key = name.strip().lower()
        if key not in PUBLIC_TABLES:
            available = ", ".join(sorted(PUBLIC_TABLES))
            raise QueryError(f"unknown table '{name}'. Available: {available}")
        conn = self.connect()
        rows = conn.execute(f"PRAGMA table_info({PUBLIC_TABLES[key]})").fetchall()
        columns = [row["name"] for row in rows]
        doc = TABLE_DOCS.get(key, "")
        text = f"{key} — {doc}\n\ncolumns:\n"
        text += "\n".join(f"  {column}" for column in columns)
        return text


def format_results(result: QueryResult, *, fmt: str = "table") -> str:
    """Render a result in the requested format."""
    if result.error:
        return f"query error: {result.error}"
    if fmt == "json":
        import json
        payload = [dict(zip(result.columns, row, strict=False)) for row in result.rows]
        return json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    if fmt == "csv":
        import csv
        import io
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(result.columns)
        for row in result.rows:
            writer.writerow(["" if value is None else value for value in row])
        return buffer.getvalue()
    if fmt == "markdown":
        lines = ["| " + " | ".join(result.columns) + " |",
                 "| " + " | ".join("---" for _ in result.columns) + " |"]
        for row in result.rows:
            lines.append("| " + " | ".join(
                "" if value is None else str(value).replace("|", "\\|")
                for value in row) + " |")
        return "\n".join(lines)
    return result.to_table()
