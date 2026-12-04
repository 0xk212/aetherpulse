"""A live web dashboard for AetherPulse.

Built on ``http.server`` from the standard library, so the dashboard adds
no dependency and essentially no overhead - it only renders what the
engine already produced.

The dashboard shows, in one screen:

* the current observation tier and the engine's own resource usage;
* active incidents ordered by severity, with their source -> path -> result
  timeline rendered as a narrative;
* a live feed of recent alerts.
"""

from __future__ import annotations

import html
import json
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlparse

from ..core.models import Incident, Severity, Stage

STAGE_ORDER = [Stage.SOURCE, Stage.PATH, Stage.RESULT, Stage.CONTEXT]
STAGE_LABEL = {
    Stage.SOURCE: "Source", Stage.PATH: "Path",
    Stage.RESULT: "Result", Stage.CONTEXT: "Context",
}
STAGE_COLOR = {
    Stage.SOURCE: "#e0533d", Stage.PATH: "#e0a33d",
    Stage.RESULT: "#c0399f", Stage.CONTEXT: "#6b7a8f",
}
SEVERITY_COLOR = {
    Severity.INFO: "#6b7a8f", Severity.LOW: "#4a90d9",
    Severity.MEDIUM: "#e0a33d", Severity.HIGH: "#e07b39",
    Severity.CRITICAL: "#e0533d",
}

CSS = """
:root {
  --bg: #0d1117; --panel: #161b22; --border: #30363d;
  --fg: #e6edf3; --muted: #8b949e; --accent: #58a6ff;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
  font-size: 14px; line-height: 1.5;
}
header {
  padding: 14px 22px; border-bottom: 1px solid var(--border);
  display: flex; align-items: center; gap: 18px; flex-wrap: wrap;
  background: var(--panel);
}
header h1 { font-size: 17px; margin: 0; letter-spacing: .5px; }
.badge {
  padding: 3px 10px; border-radius: 20px; font-size: 12px;
  border: 1px solid var(--border); color: var(--muted);
}
.badge.live { border-color: #2ea043; color: #3fb950; }
.badge.live::before { content: "● "; }
main { display: grid; grid-template-columns: 1fr 420px; gap: 18px; padding: 18px 22px; }
section {
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 8px; padding: 16px; margin-bottom: 18px;
}
section h2 {
  font-size: 13px; text-transform: uppercase; letter-spacing: 1px;
  color: var(--muted); margin: 0 0 12px; font-weight: 600;
}
table { width: 100%; border-collapse: collapse; }
th {
  text-align: left; font-size: 11px; text-transform: uppercase;
  color: var(--muted); padding: 6px 8px; border-bottom: 1px solid var(--border);
  font-weight: 600;
}
td { padding: 7px 8px; border-bottom: 1px solid #21262d; vertical-align: top; }
tr:last-child td { border-bottom: none; }
.sev {
  display: inline-block; padding: 2px 8px; border-radius: 4px;
  font-size: 11px; font-weight: 700; letter-spacing: .5px;
}
.timeline { list-style: none; padding: 0; margin: 0; }
.timeline li {
  position: relative; padding: 0 0 14px 22px;
  border-left: 2px solid var(--border); margin-left: 6px;
}
.timeline li:last-child { border-left-color: transparent; padding-bottom: 0; }
.timeline li::before {
  content: ""; position: absolute; left: -6px; top: 4px;
  width: 10px; height: 10px; border-radius: 50%;
  background: var(--stage-color, var(--accent));
}
.timeline .stage {
  font-size: 10px; text-transform: uppercase; letter-spacing: 1px;
  color: var(--stage-color, var(--accent)); font-weight: 700;
}
.timeline .title { font-weight: 600; margin: 1px 0; }
.timeline .desc { color: var(--muted); font-size: 12.5px; }
.timeline time { color: var(--muted); font-size: 11px; }
.kv { display: grid; grid-template-columns: auto 1fr; gap: 4px 14px; font-size: 13px; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.empty { color: var(--muted); font-style: italic; padding: 8px 0; }
details summary { cursor: pointer; color: var(--muted); font-size: 12px; }
pre {
  background: #0d1117; border: 1px solid var(--border); border-radius: 6px;
  padding: 10px; overflow-x: auto; font-size: 12px; margin: 6px 0 0;
}
.story {
  border-left: 3px solid var(--accent); padding: 8px 12px;
  background: #10161f; border-radius: 0 6px 6px 0; margin: 10px 0;
}
.story .narrative { font-size: 13px; color: #c9d1d9; }
.story .steps { margin: 8px 0 0; padding-left: 18px; font-size: 12.5px; }
.story .steps li { margin: 3px 0; }
.story .meta { color: var(--muted); font-size: 11.5px; margin-top: 6px; }
form.query { display: flex; gap: 8px; margin-bottom: 12px; }
form.query input {
  flex: 1; background: #0d1117; color: var(--fg);
  border: 1px solid var(--border); border-radius: 6px;
  padding: 8px 10px; font-family: ui-monospace, monospace; font-size: 13px;
}
form.query button {
  background: #1f6feb; color: #fff; border: 0; border-radius: 6px;
  padding: 8px 16px; cursor: pointer; font-weight: 600;
}
form.query button:hover { background: #388bfd; }
.tiles { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.tile {
  background: #0d1117; border: 1px solid var(--border);
  border-radius: 6px; padding: 8px 12px; min-width: 120px;
}
.tile .value { font-size: 18px; font-weight: 700; }
.tile .label { color: var(--muted); font-size: 11px; text-transform: uppercase; }
svg.graph { width: 100%; height: 620px; background: #0d1117;
  border: 1px solid var(--border); border-radius: 6px; }
svg.graph text { fill: var(--fg); font-size: 10px;
  font-family: ui-monospace, monospace; }
svg.graph .edge { stroke: #30363d; stroke-width: 1.2; }
svg.graph .node { stroke-width: 1.5; }
@media (max-width: 1000px) { main { grid-template-columns: 1fr; } }
"""


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _ts(value: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(value))


def render_story(story: dict[str, Any]) -> str:
    """The attack story of an incident, as HTML."""
    if not story:
        return ""
    parts: list[str] = []
    add = parts.append
    add("<div class='story'>")
    if story.get("narrative"):
        add(f"<div class='narrative'>{_esc(story['narrative'])}</div>")
    steps = story.get("steps", [])
    if steps:
        add("<ol class='steps'>")
        for step in steps:
            techniques = step.get("techniques") or []
            suffix = (f" <span style='color:var(--muted)' "
                      f"[{_esc(', '.join(techniques))}]</span>") if techniques else ""
            add(f"<li><b>{_esc(step.get('label', ''))}</b> — "
                f"{_esc(step.get('action', ''))}{suffix}</li>")
        add("</ol>")
    meta: list[str] = []
    if story.get("stages"):
        meta.append("stages: " + ", ".join(story["stages"]))
    if story.get("techniques"):
        meta.append("MITRE: " + ", ".join(story["techniques"]))
    if story.get("confidence") is not None:
        try:
            meta.append(f"confidence {float(story['confidence']):.0%}")
        except (TypeError, ValueError):
            pass
    if meta:
        add(f"<div class='meta'>{_esc(' · '.join(meta))}</div>")
    add("</div>")
    return "".join(parts)


def render_query_page(query: str, result: dict[str, Any] | None,
                      error: str = "", sql: str = "") -> str:
    """The interactive query console."""
    parts: list[str] = []
    add = parts.append
    add("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    add("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    add("<title>AetherPulse — Query</title>")
    add(f"<style>{CSS}</style></head><body>")
    add("<header><h1>AETHERPULSE</h1>")
    add("<span class='badge'>query console</span>")
    add("<a class='badge' href='/'>← back to the dashboard</a>")
    add("</header><main><div>")
    add("<section><h2>Query the telemetry</h2>")
    add("<form class='query' method='get' action='/query'>")
    add(f"<input name='q' value='{_esc(query)}' "
        "placeholder=\"SELECT * FROM alerts ORDER BY ts DESC LIMIT 20 "
        "— or ask in plain English\" autofocus>")
    add("<button type='submit'>Run</button>")
    add("</form>")
    if error:
        add(f"<div style='color:#e0533d;margin-bottom:10px'>{_esc(error)}</div>")
    if sql:
        add(f"<div class='mono' style='color:var(--muted);font-size:12px'>"
            f"SQL: {_esc(sql)}</div>")
    if result is not None:
        columns = result.get("columns", [])
        rows = result.get("rows", [])
        add("<div class='tiles'>")
        add(f"<div class='tile'><div class='value'>{len(rows)}</div>"
            "<div class='label'>rows</div></div>")
        add(f"<div class='tile'><div class='value'>"
            f"{result.get('elapsed_ms', 0):.1f}</div>"
            "<div class='label'>ms</div></div>")
        add("</div>")
        if not columns:
            add("<p class='empty'>The query returned nothing.</p>")
        else:
            add("<table><tr>")
            for column in columns:
                add(f"<th>{_esc(column)}</th>")
            add("</tr>")
            for row in rows:
                add("<tr>")
                for value in row:
                    text = "" if value is None else str(value)
                    if len(text) > 120:
                        text = text[:119] + "…"
                    add(f"<td class='mono'>{_esc(text)}</td>")
                add("</tr>")
            add("</table>")
        if result.get("truncated"):
            add("<div style='color:var(--muted);font-size:12px;margin-top:6px'>"
                "the result was truncated</div>")
    add("</section>")
    add("<section><h2>Available tables</h2><div class='mono' "
        "style='font-size:12px;color:var(--muted)'>"
        "signals · alerts · incidents · timeline · processes · "
        "network_flows · users · rules</div></section>")
    add("</div></main></body></html>")
    return "".join(parts)


NODE_COLOUR = {
    "process": "#4f8ef7", "file": "#f7b84b", "net": "#57c785",
    "user": "#b57bee", "container": "#f77b4f",
}


def render_graph_page(graph: dict[str, Any]) -> str:
    """The attack path visualisation, drawn as an inline SVG."""
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    parts: list[str] = []
    add = parts.append
    add("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    add("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    add("<title>AetherPulse — Attack paths</title>")
    add(f"<style>{CSS}</style></head><body>")
    add("<header><h1>AETHERPULSE</h1>")
    add("<span class='badge'>behavioural graph</span>")
    add(f"<span class='badge'>{len(nodes)} nodes</span>")
    add(f"<span class='badge'>{len(edges)} edges</span>")
    add("<a class='badge' href='/'>← back to the dashboard</a>")
    add("</header><main><div>")
    add("<section><h2>Attack paths</h2>")
    if not nodes:
        add("<p class='empty'>The behavioural graph is empty so far.</p>")
    else:
        add(_render_svg_graph(nodes, edges))
    add("</section>")
    paths = graph.get("attack_paths", [])
    add("<section><h2>Paths to suspicious destinations</h2>")
    if not paths:
        add("<p class='empty'>No complete path yet.</p>")
    else:
        add("<table><tr><th>Origin</th><th>Middle</th><th>Target</th></tr>")
        for path in paths:
            origin = path.get("origin", {})
            middle = path.get("middle", {})
            target = path.get("target", {})
            add(f"<tr><td class='mono'>{_esc(origin.get('label', ''))}</td>"
                f"<td class='mono'>{_esc(middle.get('label', ''))}</td>"
                f"<td class='mono'>{_esc(target.get('label', ''))}</td></tr>")
        add("</table>")
    add("</section>")
    add("</div></main></body></html>")
    return "".join(parts)


def _render_svg_graph(nodes: list[dict[str, Any]],
                      edges: list[dict[str, Any]]) -> str:
    """A simple layered rendering of the behavioural graph.

    The graph of a busy host has hundreds of nodes, which would turn
    into an unreadable hairball. The nodes are therefore ranked: the
    ones that talk to the network come first, then the ones that are
    connected to them, then the rest by how often they were seen. Only
    the most interesting part of the graph is drawn - the whole graph
    is always available as JSON and as Graphviz.
    """
    limit_per_column = 18
    limit_total = 90
    interesting: set[str] = set()
    for edge in edges:
        if str(edge.get("kind", "")).startswith("net"):
            interesting.add(str(edge.get("src")))
            interesting.add(str(edge.get("dst")))

    def rank(node: dict[str, Any]) -> tuple[int, int, str]:
        node_id = str(node.get("id"))
        kind = str(node.get("kind"))
        score = 0
        if node_id in interesting:
            score += 2
        if kind == "net":
            score += 3
        elif kind == "process":
            score += 1
        return (-score, -int(node.get("count", 1) or 1), node_id)

    ordered = sorted(nodes, key=rank)
    columns: dict[str, list[dict[str, Any]]] = {}
    for node in ordered:
        kind = str(node.get("kind", "other"))
        bucket = columns.setdefault(kind, [])
        if len(bucket) >= limit_per_column:
            continue
        bucket.append(node)
        if sum(len(group) for group in columns.values()) >= limit_total:
            break

    order = [kind for kind in ("process", "user", "file", "container", "net")
             if kind in columns]
    order.extend(sorted(set(columns) - set(order)))
    width = 1000
    spacing = 22
    needed = max((len(columns[kind]) for kind in order), default=1) * spacing
    height = max(600, needed + 40)
    column_width = width / max(len(order), 1)
    positions: dict[str, tuple[float, float]] = {}
    for index, kind in enumerate(order):
        group = columns[kind]
        step = height / (len(group) + 1)
        for position, node in enumerate(group):
            x = column_width * (index + 0.5)
            y = step * (position + 1)
            positions[str(node.get("id"))] = (x, y)
    visible = set(positions)
    parts: list[str] = []
    add = parts.append
    add(f"<svg class='graph' viewBox='0 0 {width} {height}' "
        "preserveAspectRatio='xMidYMid meet'>")
    add("<defs><marker id='arrow' markerWidth='8' markerHeight='8' "
        "refX='8' refY='3' orient='auto'>"
        "<path d='M0,0 L0,6 L8,3 z' fill='#30363d'/></marker></defs>")
    for edge in edges:
        source = positions.get(str(edge.get("src")))
        target = positions.get(str(edge.get("dst")))
        if source is None or target is None:
            continue
        add(f"<line class='edge' x1='{source[0]:.0f}' y1='{source[1]:.0f}' "
            f"x2='{target[0]:.0f}' y2='{target[1]:.0f}' "
            "marker-end='url(#arrow)'/>")
    for node in nodes:
        node_id = str(node.get("id"))
        if node_id not in visible:
            continue
        point = positions[node_id]
        colour = NODE_COLOUR.get(str(node.get("kind")), "#888888")
        label = str(node.get("label", ""))[:24]
        add(f"<circle class='node' cx='{point[0]:.0f}' cy='{point[1]:.0f}' "
            f"r='7' fill='{colour}'>"
            f"<title>{_esc(label)} ({_esc(node.get('kind', ''))}, "
            f"seen {int(node.get('count', 1) or 1)}x)</title></circle>")
        add(f"<text x='{point[0]:.0f}' y='{point[1] - 11:.0f}' "
            f"text-anchor='middle'>{_esc(label)}</text>")
    add("</svg>")
    if len(visible) < len(nodes):
        add(f"<div style='color:var(--muted);font-size:12px;margin-top:6px'>"
            f"showing the {len(visible)} most relevant nodes of "
            f"{len(nodes)} — the full graph is available as JSON "
            f"at /api/graph</div>")
    return "".join(parts)


def render_dashboard(status: dict[str, Any], incidents: list[Incident],
                     alerts: list[dict[str, Any]]) -> str:
    """Render the full dashboard page."""
    parts: list[str] = []
    add = parts.append

    add("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    add("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    add("<title>AetherPulse — Live Monitor</title>")
    add(f"<style>{CSS}</style></head><body>")

    # -- header ------------------------------------------------------------
    tier = status.get("tier", "?")
    add("<header>")
    add("<h1>AETHERPULSE</h1>")
    add("<span class='badge live'>LIVE</span>")
    add(f"<span class='badge'>tier: {_esc(tier)}</span>")
    add(f"<span class='badge'>cpu {status.get('cpu_percent', 0)}%</span>")
    add(f"<span class='badge'>rss {status.get('rss_mb', 0)} MB</span>")
    add(f"<span class='badge'>alerts {status.get('alerts', 0)}</span>")
    add(f"<span class='badge'>incidents {status.get('incidents', 0)}</span>")
    add(f"<span class='badge'>db {status.get('db_mb', 0)} MB</span>")
    add("<a class='badge' href='/query'>query</a>")
    add("<a class='badge' href='/graph'>graph</a>")
    add("<span class='badge' style='margin-left:auto'>refresh 5s</span>")
    add("</header><main>")

    # -- left column: incidents -------------------------------------------
    add("<div>")
    add("<section><h2>Active incidents</h2>")
    if not incidents:
        add("<p class='empty'>No incidents detected. The host looks quiet.</p>")
    else:
        for incident in incidents:
            color = SEVERITY_COLOR.get(incident.severity, "#8b949e")
            add("<div style='margin-bottom:26px'>")
            add("<h3 style='margin:0 0 4px;font-size:15px'>")
            add(f"<span class='sev' style='background:{color};color:#0d1117'>"
                f"{_esc(incident.severity.value.upper())}</span> ")
            add(f"{_esc(incident.title)}</h3>")
            add(f"<div class='mono' style='color:var(--muted);font-size:11.5px;margin-bottom:10px'>"
                f"id={_esc(incident.id)} · score={incident.score:.0f} · "
                f"{_ts(incident.first_seen)} → {_ts(incident.last_seen)} · "
                f"{len(incident.alerts)} alerts</div>")
            add("<ul class='timeline'>")
            for entry in incident.timeline:
                sc = STAGE_COLOR.get(entry.stage, "#58a6ff")
                add(f"<li style='--stage-color:{sc}'>")
                add(f"<div class='stage'>{_esc(STAGE_LABEL.get(entry.stage, entry.stage.value))}</div>")
                add(f"<div class='title'>{_esc(entry.title)}</div>")
                add(f"<div class='desc'>{_esc(entry.description)}</div>")
                add(f"<time>{_ts(entry.ts)}</time>")
                if entry.evidence:
                    add("<details><summary>evidence</summary><pre>")
                    add(_esc(json.dumps(entry.evidence[:5], indent=2)[:2500]))
                    add("</pre></details>")
                add("</li>")
            add("</ul>")
            if incident.story:
                add("<details open><summary>attack story</summary>")
                add(render_story(incident.story))
                add("</details>")
            if incident.entities:
                add("<details><summary>entities</summary><div class='kv'>")
                for key, value in list(incident.entities.items())[:12]:
                    add(f"<dt>{_esc(key)}</dt><dd class='mono'>{_esc(str(value)[:90])}</dd>")
                add("</div></details>")
            add("</div>")
    add("</section>")
    add("</div>")

    # -- right column: alerts + runtime -----------------------------------
    add("<div>")
    add("<section><h2>Recent alerts</h2>")
    if not alerts:
        add("<p class='empty'>No alerts yet.</p>")
    else:
        add("<table><tr><th>Time</th><th>Sev</th><th>Rule</th></tr>")
        for alert in alerts[:40]:
            sev = alert.get("severity", "info")
            color = SEVERITY_COLOR.get(Severity(sev), "#8b949e")
            add(f"<tr><td class='mono' style='white-space:nowrap'>{_ts(alert.get('ts', 0))}</td>")
            add(f"<td><span class='sev' style='background:{color};color:#0d1117'>"
                f"{_esc(sev[:4].upper())}</span></td>")
            add(f"<td><code>{_esc(alert.get('rule',''))}</code><br>"
                f"<span style='color:var(--muted);font-size:12px'>"
                f"{_esc(str(alert.get('title',''))[:70])}</span></td></tr>")
        add("</table>")
    add("</section>")

    add("<section><h2>Runtime</h2><dl class='kv'>")
    for key in ("uptime_seconds", "cycles", "signals", "signals_per_minute",
                "cpu_percent", "rss_mb", "throttle", "db_mb"):
        add(f"<dt>{_esc(key.replace('_', ' '))}</dt><dd class='mono'>{_esc(status.get(key, 0))}</dd>")
    add("</dl>")
    targets = status.get("targets", [])
    if targets:
        add(f"<div style='margin-top:10px;font-size:12px;color:var(--muted)'>"
            f"targets: {_esc(', '.join(targets))}</div>")
    add("</section>")
    add("</div>")

    add("</main>")
    add("<script>setTimeout(function(){location.reload();},5000);</script>")
    add("</body></html>")
    return "".join(parts)


class DashboardHandler(BaseHTTPRequestHandler):
    """Serves the dashboard and a small JSON API."""

    server_version = "AetherPulse"
    provider: Callable[[], tuple[dict[str, Any], list[Incident], list[dict[str, Any]]]] = \
        staticmethod(lambda: ({}, [], []))
    token: str = ""
    #: The optional services the dashboard can call: ``query``,
    #: ``nlquery``, ``story``, ``graph`` and ``hunts``. Each one is a
    #: callable that returns a JSON-serialisable dictionary.
    services: ClassVar[dict[str, Callable[..., Any]]] = {}

    def log_message(self, fmt: str, *args: Any) -> None:
        """Silence the default access log to keep the console clean."""

    def _authorised(self) -> bool:
        if not self.token:
            return True
        supplied = self.headers.get("X-AetherPulse-Token", "")
        if supplied == self.token:
            return True
        query = urlparse(self.path).query
        for part in query.split("&"):
            if part == f"token={self.token}":
                return True
        return False

    def do_GET(self) -> None:
        if not self._authorised():
            self.send_response(403)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"forbidden: invalid token")
            return
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)
        status, incidents, alerts = self.provider()
        if path in ("/", "/index.html"):
            body = render_dashboard(status, incidents, alerts).encode("utf-8")
            content_type = "text/html; charset=utf-8"
        elif path == "/api/status":
            body = json.dumps(status, indent=2, default=str).encode("utf-8")
            content_type = "application/json"
        elif path == "/api/incidents":
            body = json.dumps([i.to_dict() for i in incidents],
                               indent=2, default=str).encode("utf-8")
            content_type = "application/json"
        elif path == "/api/alerts":
            body = json.dumps(alerts, indent=2, default=str).encode("utf-8")
            content_type = "application/json"
        elif path.startswith("/api/story"):
            incident_id = path[len("/api/story"):].strip("/")
            body = self._service_json("story", incident_id)
            content_type = "application/json"
        elif path == "/api/graph":
            body = self._service_json("graph")
            content_type = "application/json"
        elif path == "/api/hunts":
            body = self._service_json("hunts")
            content_type = "application/json"
        elif path == "/api/query":
            query = (params.get("q") or [""])[0]
            body = self._service_json("query", query)
            content_type = "application/json"
        elif path == "/api/nlquery":
            question = (params.get("q") or [""])[0]
            body = self._service_json("nlquery", question)
            content_type = "application/json"
        elif path == "/query":
            query = (params.get("q") or [""])[0]
            result: dict[str, Any] | None = None
            error = ""
            sql = ""
            if query.strip():
                try:
                    payload = self._call("query", query)
                    result = payload.get("result") if isinstance(payload, dict) else None
                    sql = str(payload.get("sql", "")) if isinstance(payload, dict) else ""
                    if isinstance(payload, dict) and payload.get("error"):
                        error = str(payload["error"])
                except Exception as exc:
                    error = str(exc)
            body = render_query_page(query, result, error, sql).encode("utf-8")
            content_type = "text/html; charset=utf-8"
        elif path == "/graph":
            graph: dict[str, Any] = {}
            try:
                payload = self._call("graph")
                if isinstance(payload, dict):
                    graph = payload.get("graph", payload)
            except Exception:
                graph = {}
            body = render_graph_page(graph).encode("utf-8")
            content_type = "text/html; charset=utf-8"
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"not found")
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # -- services -----------------------------------------------------------
    def _call(self, name: str, *args: Any) -> Any:
        """Call one of the registered services."""
        service = self.services.get(name)
        if service is None:
            raise KeyError(f"the {name} service is not available")
        return service(*args)

    def _service_json(self, name: str, *args: Any) -> bytes:
        try:
            payload = self._call(name, *args)
        except KeyError as exc:
            return json.dumps({"error": str(exc)}).encode("utf-8")
        except Exception as exc:
            return json.dumps({"error": str(exc)}).encode("utf-8")
        return json.dumps(payload, indent=2, default=str).encode("utf-8")


class Dashboard:
    """Runs the dashboard HTTP server in a background thread."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8787,
                 token: str = "") -> None:
        self.host = host
        self.port = port
        self.token = token
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url = ""

    def start(self, provider: Callable[[], tuple[dict[str, Any], list[Incident], list[dict[str, Any]]]],
              services: dict[str, Callable[..., Any]] | None = None) -> None:
        handler = type("BoundHandler", (DashboardHandler,), {
            "provider": staticmethod(provider),
            "token": self.token,
            "services": dict(services or {}),
        })
        try:
            self._server = ThreadingHTTPServer((self.host, self.port), handler)
        except OSError as exc:
            raise RuntimeError(f"could not bind dashboard to {self.host}:{self.port}: {exc}") from exc
        self._server.daemon_threads = True
        self.url = f"http://{self.host}:{self.port}/"
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True, name="aetherpulse-dashboard")
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
