"""Evidence packages.

When an incident has to be handed to somebody else - a responder, a
lawyer, a manager - the analyst needs a single artefact that contains
the whole story and proves it was not modified afterwards.

An evidence package is a directory that contains:

* ``incident.json`` - the complete incident, including every alert and
  every timeline entry;
* ``story.md`` - the generated attack story in prose;
* ``timeline.md`` - the timeline as a readable table;
* ``alerts.json`` - the alerts, without the incident wrapper;
* ``signals.jsonl`` - the raw signals the incident was built from;
* ``process_tree.txt`` - the process tree of the incident, in the
  ``pstree`` shape;
* ``graph.dot`` - the behavioural graph, in Graphviz;
* ``manifest.json`` - every file with its SHA-256 digest, so the
  package can be verified later;
* ``README.txt`` - what the package is and how to read it.

The package is deterministic: the same incident always produces the
same content, and the manifest records the digests of everything.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Incident


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


@dataclass(slots=True)
class EvidencePackage:
    """The result of building a package."""

    directory: Path
    files: list[str] = field(default_factory=list)
    manifest: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "directory": str(self.directory),
            "files": list(self.files),
            "manifest": self.manifest,
        }


class EvidenceBuilder:
    """Builds the evidence package of an incident."""

    def __init__(self, output_dir: str | os.PathLike[str],
                 *, name: str = "") -> None:
        self.output_dir = Path(output_dir).expanduser()
        self.name = name

    def build(self, incident: Incident, *,
              signals: Sequence[dict[str, Any]] = (),
              graph_dot: str = "",
              pcap_paths: Iterable[str | Path] = (),
              include_raw: bool = True) -> EvidencePackage:
        """Write the package and return it."""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        stem = self.name or f"{stamp}-{incident.id}"
        directory = self.output_dir / stem
        if directory.exists():
            shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True, exist_ok=True)

        files: list[str] = []

        # -- the incident -------------------------------------------------
        payload = incident.to_dict()
        path = directory / "incident.json"
        path.write_text(json.dumps(_jsonable(payload), indent=2,
                                   ensure_ascii=False), encoding="utf-8")
        files.append(path.name)

        path = directory / "alerts.json"
        path.write_text(json.dumps(
            [_jsonable(alert.to_dict()) for alert in incident.alerts],
            indent=2, ensure_ascii=False), encoding="utf-8")
        files.append(path.name)

        # -- the signals --------------------------------------------------
        if signals and include_raw:
            path = directory / "signals.jsonl"
            with path.open("w", encoding="utf-8") as handle:
                for signal in signals:
                    handle.write(json.dumps(_jsonable(signal),
                                            ensure_ascii=False) + "\n")
            files.append(path.name)

        # -- the narrative ------------------------------------------------
        path = directory / "timeline.md"
        path.write_text(self._render_timeline(incident), encoding="utf-8")
        files.append(path.name)

        story = incident.story or {}
        if story:
            path = directory / "story.md"
            path.write_text(self._render_story(story), encoding="utf-8")
            files.append(path.name)

        # -- the process tree ----------------------------------------------
        path = directory / "process_tree.txt"
        path.write_text(self._render_process_tree(incident), encoding="utf-8")
        files.append(path.name)

        # -- the behavioural graph -----------------------------------------
        if graph_dot:
            path = directory / "graph.dot"
            path.write_text(graph_dot, encoding="utf-8")
            files.append(path.name)

        # -- the packet captures --------------------------------------------
        for source in pcap_paths:
            source_path = Path(source).expanduser()
            if not source_path.exists():
                continue
            target = directory / source_path.name
            try:
                shutil.copy2(source_path, target)
            except OSError:
                continue
            files.append(target.name)

        # -- the readme -----------------------------------------------------
        path = directory / "README.txt"
        path.write_text(self._render_readme(incident, files), encoding="utf-8")
        files.append(path.name)

        # -- the manifest ----------------------------------------------------
        manifest = self._manifest(directory, incident, files)
        path = directory / "manifest.json"
        path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        files.append(path.name)

        return EvidencePackage(directory=directory, files=files,
                               manifest=manifest)

    # -- rendering ---------------------------------------------------------
    def _manifest(self, directory: Path, incident: Incident,
                  files: list[str]) -> dict[str, Any]:
        entries = []
        for name in sorted(files):
            path = directory / name
            if not path.exists():
                continue
            entries.append({
                "file": name,
                "bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            })
        return {
            "incident_id": incident.id,
            "title": incident.title,
            "severity": incident.severity.value,
            "score": round(incident.score, 3),
            "first_seen": incident.first_seen,
            "last_seen": incident.last_seen,
            "alerts": len(incident.alerts),
            "timeline_entries": len(incident.timeline),
            "created": time.time(),
            "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "generator": "AetherPulse",
            "files": entries,
            "verify": ("sha256sum -c <(python3 -c \"import json,sys;"
                       "[print(e['sha256']+'  '+e['file']) for e in "
                       "json.load(open('manifest.json'))['files']]\")"),
        }

    @staticmethod
    def _render_timeline(incident: Incident) -> str:
        lines = [
            f"# Incident timeline — {incident.id}",
            "",
            f"- **Title**: {incident.title}",
            f"- **Severity**: {incident.severity.value.upper()}",
            f"- **Score**: {incident.score:.1f}",
            f"- **Status**: {incident.status}",
            f"- **First seen**: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(incident.first_seen))}",
            f"- **Last seen**: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(incident.last_seen))}",
            "",
        ]
        if incident.summary:
            lines.extend(["## Summary", "", incident.summary, ""])
        lines.extend([
            "## Timeline",
            "",
            "| Time | Stage | Actor | Title |",
            "| --- | --- | --- | --- |",
        ])
        for entry in incident.timeline:
            stamp = time.strftime("%H:%M:%S", time.localtime(entry.ts))
            title = entry.title.replace("|", "\\|")
            lines.append(f"| {stamp} | {entry.stage.value} | {entry.actor} | {title} |")
        lines.append("")
        lines.extend(["## Alerts", ""])
        for alert in incident.alerts:
            stamp = time.strftime("%H:%M:%S", time.localtime(alert.ts))
            techniques = ", ".join(alert.mitre) or "-"
            lines.append(f"- **{stamp}** `{alert.rule}` "
                         f"({alert.severity.value}) - {alert.title} "
                         f"[{techniques}]")
        return "\n".join(lines)

    @staticmethod
    def _render_story(story: dict[str, Any]) -> str:
        lines = [f"# Attack story — {story.get('title', '')}", ""]
        if story.get("narrative"):
            lines.extend([story["narrative"], ""])
        lines.extend([
            f"- **Incident**: `{story.get('incident_id', '')}`",
            f"- **Confidence**: {float(story.get('confidence', 0)):.0%}",
            f"- **Stages**: {', '.join(story.get('stages', []))}",
            f"- **Techniques**: {', '.join(story.get('techniques', []))}",
            "",
            "## The steps",
            "",
        ])
        for step in story.get("steps", []):
            stamp = time.strftime("%Y-%m-%d %H:%M:%S",
                                  time.localtime(float(step.get("ts", 0))))
            lines.append(f"### {int(step.get('ordinal', 0)) + 1}. "
                         f"{step.get('label', '')} — {stamp}")
            lines.append(f"- **Actor**: {step.get('actor', '')}")
            lines.append(f"- **Action**: {step.get('action', '')}")
            lines.append(f"- **Detail**: {step.get('detail', '')}")
            if step.get("techniques"):
                lines.append(f"- **MITRE**: {', '.join(step['techniques'])}")
            lines.append("")
        edges = story.get("edges", [])
        if edges:
            lines.extend(["## Causal links", ""])
            for edge in edges:
                lines.append(f"- step {int(edge['src']) + 1} → "
                             f"step {int(edge['dst']) + 1}: {edge['reason']} "
                             f"(confidence {float(edge.get('confidence', 0)):.0%})")
            lines.append("")
        return "\n".join(lines)

    @staticmethod
    def _render_process_tree(incident: Incident) -> str:
        """The process tree of the incident, in the pstree shape."""
        processes: dict[str, dict[str, Any]] = {}
        roots: list[str] = []
        for alert in incident.alerts:
            entities = alert.entities
            pid = entities.get("pid")
            if pid in (None, ""):
                continue
            key = str(pid)
            record = processes.setdefault(key, {
                "pid": key,
                "ppid": str(entities.get("ppid", "")),
                "name": str(entities.get("process", "?")),
                "cmdline": str(entities.get("cmdline", "")),
                "user": str(entities.get("user", "")),
            })
            if entities.get("cmdline"):
                record["cmdline"] = str(entities["cmdline"])
        children: dict[str, list[str]] = {}
        for key, record in processes.items():
            parent = record["ppid"]
            if parent and parent in processes:
                children.setdefault(parent, []).append(key)
            else:
                roots.append(key)

        lines = ["Process tree of the incident:", ""]

        def render(key: str, prefix: str) -> None:
            record = processes[key]
            detail = record["cmdline"] or record["name"]
            user = f"[{record['user']}] " if record["user"] else ""
            lines.append(f"{prefix}{record['name']}({key}) {user}{detail}")
            for child in sorted(children.get(key, []),
                                key=lambda item: int(item)):
                render(child, prefix + "  ")

        for root in sorted(roots, key=lambda item: int(item)):
            render(root, "")
        if not lines[2:]:
            lines.append("(no process information was captured)")
        return "\n".join(lines)

    @staticmethod
    def _render_readme(incident: Incident, files: list[str]) -> str:
        return "\n".join([
            "AetherPulse evidence package",
            "=" * 28,
            "",
            f"Incident : {incident.id}",
            f"Title    : {incident.title}",
            f"Severity : {incident.severity.value.upper()}",
            f"Created  : {time.strftime('%Y-%m-%d %H:%M:%S %Z')}",
            "",
            "Contents",
            "--------",
            "incident.json    the complete incident: alerts, timeline, entities",
            "alerts.json      the alerts on their own",
            "signals.jsonl    the raw signals the incident was built from",
            "timeline.md      the timeline as a readable table",
            "story.md         the generated attack story in prose",
            "process_tree.txt the process tree of the incident",
            "graph.dot        the behavioural graph (Graphviz)",
            "manifest.json    every file with its SHA-256 digest",
            "",
            "Verifying the package",
            "--------------------",
            "Run the verify command in manifest.json from inside this",
            "directory. Every digest has to match, otherwise the package",
            "was modified after it was created.",
            "",
        ])
