"""The plugin system.

A monitoring engine that cannot be extended will always be smaller than
the problem it faces. AetherPulse therefore treats four kinds of
extension as first class:

* **collectors** - produce signals from a source the engine does not
  know about (a cloud audit log, a container runtime API, a hardware
  watchdog);
* **rules** - detection logic that is specific to one environment;
* **notifiers** - deliver alerts somewhere else (a chat room, a ticketing
  system, a pager);
* **enrichers** - add context to an alert (threat intelligence, an asset
  inventory, a business calendar).

A plugin is a plain Python file. It is imported from a directory, it
declares its kind, and the engine calls it at the right moment. There
is no manifest, no package manager and no network access: the whole
system is "a directory of Python files".

.. code-block:: python

    # ~/.local/share/aetherpulse/plugins/cloudtrail.py
    from aetherpulse.support.plugins import CollectorPlugin, register
    from aetherpulse.core.models import Signal, Severity, Stage

    @register
    class CloudTrail(CollectorPlugin):
        name = "cloudtrail"
        description = "reads the AWS CloudTrail feed"

        def collect(self):
            return [Signal(ts=0, collector=self.name, host="aws",
                           category="cloud", action="api_call",
                           severity_hint=Severity.INFO,
                           stage_hint=Stage.SOURCE,
                           entities={"service": "iam"},
                           raw="AssumeRole")]

The engine loads every ``*.py`` file in the configured directories, in
alphabetical order, and reports what it found.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Alert, Signal
from ..detection.rules import Rule, RuleContext

#: The kinds of plugin the engine knows.
KIND_COLLECTOR = "collector"
KIND_RULE = "rule"
KIND_NOTIFIER = "notifier"
KIND_ENRICHER = "enricher"

KINDS = (KIND_COLLECTOR, KIND_RULE, KIND_NOTIFIER, KIND_ENRICHER)


class Plugin:
    """The base class of every plugin."""

    name: str = "plugin"
    version: str = "0.0.0"
    description: str = ""
    kind: str = ""

    def setup(self, context: Any) -> None:
        """Called once, before the plugin is used."""

    def teardown(self) -> None:
        """Called when the engine stops."""

    def health(self) -> tuple[bool, str]:
        """Whether the plugin is usable right now."""
        return True, ""


class CollectorPlugin(Plugin):
    """Produces signals."""

    kind = KIND_COLLECTOR
    #: How often the collector wants to be called, in seconds.
    interval: float = 10.0

    def collect(self) -> list[Signal]:
        raise NotImplementedError


class NotifierPlugin(Plugin):
    """Delivers alerts somewhere else."""

    kind = KIND_NOTIFIER

    def notify(self, alert: Alert) -> bool:
        raise NotImplementedError


class EnricherPlugin(Plugin):
    """Adds context to an alert."""

    kind = KIND_ENRICHER

    def enrich(self, alert: Alert) -> dict[str, Any]:
        raise NotImplementedError


class RulePlugin(Rule):
    """A detection rule that lives in a plugin file."""

    kind = KIND_RULE

    def __init__(self, context: RuleContext) -> None:
        super().__init__(context)
        self.plugin_name = getattr(self, "name", "plugin_rule")

    # A rule plugin also honours the plugin lifecycle.
    def setup(self, context: Any) -> None:
        """Called once, before the plugin is used."""

    def teardown(self) -> None:
        """Called when the engine stops."""

    def health(self) -> tuple[bool, str]:
        """Whether the plugin is usable right now."""
        return True, ""


#: The registry a plugin file writes into when it uses the decorator.
_REGISTRY: list[type] = []


def register(cls: type) -> type:
    """Register a plugin class. Usable as a decorator."""
    _REGISTRY.append(cls)
    return cls


@dataclass(slots=True)
class LoadedPlugin:
    """A plugin that was loaded successfully."""

    name: str
    kind: str
    version: str
    description: str
    instance: Any
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "version": self.version,
            "description": self.description,
            "source": self.source,
        }


@dataclass(slots=True)
class PluginManager:
    """Finds, loads and owns the plugins."""

    context: RuleContext
    paths: list[Path] = field(default_factory=list)
    disabled: set[str] = field(default_factory=set)
    plugins: list[LoadedPlugin] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    _collectors: list[CollectorPlugin] = field(default_factory=list)
    _notifiers: list[NotifierPlugin] = field(default_factory=list)
    _enrichers: list[EnricherPlugin] = field(default_factory=list)
    _rules: list[Rule] = field(default_factory=list)

    # -- discovery ---------------------------------------------------------
    def discover(self) -> list[Path]:
        """The plugin files that would be loaded."""
        files: list[Path] = []
        for directory in self.paths:
            root = Path(directory).expanduser()
            if not root.is_dir():
                continue
            for path in sorted(root.glob("*.py")):
                if path.name.startswith("_"):
                    continue
                files.append(path)
        return files

    def load_all(self) -> list[LoadedPlugin]:
        """Import every plugin file and instantiate what it declares."""
        for path in self.discover():
            self.load_file(path)
        return self.plugins

    def load_file(self, path: str | Path) -> list[LoadedPlugin]:
        """Import one plugin file."""
        file_path = Path(path).expanduser()
        before = len(_REGISTRY)
        module_name = f"aetherpulse_plugin_{file_path.stem}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            if spec is None or spec.loader is None:
                raise ImportError(f"cannot load {file_path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
        except Exception as exc:
            self.errors.append(f"{file_path}: {exc}")
            return []
        # Anything the module registered with the decorator.
        declared = list(_REGISTRY[before:])
        del _REGISTRY[before:]
        # Plus any class in the module that declares a kind. Only the
        # classes *defined* in the file count: an imported base class
        # is not a plugin.
        for value in vars(module).values():
            if not isinstance(value, type):
                continue
            if value in declared:
                continue
            if getattr(value, "__module__", "") != module.__name__:
                continue
            if getattr(value, "kind", "") in KINDS:
                declared.append(value)
        loaded: list[LoadedPlugin] = []
        for cls in declared:
            try:
                instance = self._instantiate(cls, file_path)
            except Exception as exc:
                self.errors.append(f"{file_path}: {cls.__name__}: {exc}")
                continue
            if instance.name in self.disabled:
                continue
            entry = LoadedPlugin(
                name=instance.name,
                kind=instance.kind,
                version=getattr(instance, "version", "0.0.0"),
                description=getattr(instance, "description", ""),
                instance=instance,
                source=str(file_path),
            )
            self.plugins.append(entry)
            loaded.append(entry)
            self._dispatch(entry)
        return loaded

    def _instantiate(self, cls: type, source: Path) -> Any:
        if issubclass(cls, RulePlugin) or (issubclass(cls, Rule)
                                           and getattr(cls, "kind", "") == KIND_RULE):
            return cls(self.context)
        return cls()

    def _dispatch(self, entry: LoadedPlugin) -> None:
        instance = entry.instance
        try:
            instance.setup(self.context)
        except Exception as exc:
            self.errors.append(f"{entry.name}: setup failed: {exc}")
        if entry.kind == KIND_COLLECTOR:
            self._collectors.append(instance)
        elif entry.kind == KIND_NOTIFIER:
            self._notifiers.append(instance)
        elif entry.kind == KIND_ENRICHER:
            self._enrichers.append(instance)
        elif entry.kind == KIND_RULE:
            self._rules.append(instance)

    # -- use ---------------------------------------------------------------
    def collect(self) -> list[Signal]:
        """Call every collector plugin."""
        signals: list[Signal] = []
        for collector in self._collectors:
            try:
                signals.extend(collector.collect() or [])
            except Exception as exc:
                self.errors.append(f"{collector.name}: collect failed: {exc}")
        return signals

    def notify(self, alert: Alert) -> int:
        """Call every notifier plugin."""
        delivered = 0
        for notifier in self._notifiers:
            try:
                if notifier.notify(alert):
                    delivered += 1
            except Exception as exc:
                self.errors.append(f"{notifier.name}: notify failed: {exc}")
        return delivered

    def enrich(self, alert: Alert) -> dict[str, Any]:
        """Call every enricher plugin and merge their additions."""
        context: dict[str, Any] = {}
        for enricher in self._enrichers:
            try:
                addition = enricher.enrich(alert)
                if isinstance(addition, dict):
                    context.update(addition)
            except Exception as exc:
                self.errors.append(f"{enricher.name}: enrich failed: {exc}")
        return context

    @property
    def rules(self) -> list[Rule]:
        return list(self._rules)

    @property
    def collectors(self) -> list[CollectorPlugin]:
        return list(self._collectors)

    def teardown(self) -> None:
        for entry in self.plugins:
            try:
                entry.instance.teardown()
            except Exception:  # pragma: no cover - defensive
                pass

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugins": [entry.to_dict() for entry in self.plugins],
            "errors": list(self.errors),
            "counts": {
                KIND_COLLECTOR: len(self._collectors),
                KIND_RULE: len(self._rules),
                KIND_NOTIFIER: len(self._notifiers),
                KIND_ENRICHER: len(self._enrichers),
            },
        }

    def summary(self) -> str:
        if not self.plugins:
            return "no plugins loaded"
        counts: dict[str, int] = {}
        for entry in self.plugins:
            counts[entry.kind] = counts.get(entry.kind, 0) + 1
        parts = [f"{count} {kind}" for kind, count in sorted(counts.items())]
        return ", ".join(parts)
