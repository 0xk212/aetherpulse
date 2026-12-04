# Plugins

AetherPulse can be extended with a directory of plain Python files. There is
no manifest, no package manager and no network access — a plugin is a file,
and the engine imports it at startup.

Four kinds of extension are first class:

| Kind | Base class | Purpose |
| :--- | :--- | :--- |
| Collector | `CollectorPlugin` | Produce signals from a source the engine does not know |
| Rule | `RulePlugin` (or any `Rule` with `kind = "rule"`) | Environment-specific detection logic |
| Notifier | `NotifierPlugin` | Deliver alerts to a chat room, ticket system or pager |
| Enricher | `EnricherPlugin` | Add context to an alert |

## Enabling plugins

```toml
[plugins]
enabled = true
paths = ["~/.local/share/aetherpulse/plugins"]
disabled = []
```

Every `*.py` file in each directory is loaded in alphabetical order. Files
whose name starts with `_` are ignored. Inspect what loaded with:

```bash
aetherpulse plugins
aetherpulse plugins --json
```

## Collector plugin

```python
from aetherpulse.core.models import Severity, Signal, Stage
from aetherpulse.support.plugins import CollectorPlugin, register


@register
class CloudTrail(CollectorPlugin):
    name = "cloudtrail"
    version = "0.1.0"
    description = "Reads the AWS CloudTrail feed"
    interval = 10.0

    def collect(self) -> list[Signal]:
        return [
            Signal(
                ts=0.0,
                collector=self.name,
                host="aws",
                category="cloud",
                action="api_call",
                severity_hint=Severity.INFO,
                stage_hint=Stage.SOURCE,
                entities={"service": "iam", "user": "deploy"},
                raw="AssumeRole",
            )
        ]
```

## Rule plugin

```python
from aetherpulse.core.models import Alert, Severity, Signal, Stage
from aetherpulse.support.plugins import RulePlugin


class SuspiciousDownload(RulePlugin):
    name = "suspicious_download"
    description = "A downloader wrote into a temporary directory."
    severity = Severity.HIGH
    stage = Stage.PATH

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.category != "process":
            return None
        if signal.entities.get("process") not in {"curl", "wget"}:
            return None
        if "/tmp/" not in str(signal.entities.get("cmdline", "")):
            return None
        return self.alert(
            signal,
            title="Downloader wrote to a temporary directory",
            description="A downloader targeted /tmp, a common dropper location.",
        )
```

Rule plugins are constructed with the shared `RuleContext` and receive the
same signals as built-in rules.

## Notifier plugin

```python
from aetherpulse.core.models import Alert
from aetherpulse.support.plugins import NotifierPlugin


class Webhook(NotifierPlugin):
    name = "webhook"
    description = "Posts alerts to an internal endpoint."

    def notify(self, alert: Alert) -> bool:
        # Send the alert; return True when delivery succeeded.
        return True
```

## Enricher plugin

```python
from typing import Any

from aetherpulse.core.models import Alert
from aetherpulse.support.plugins import EnricherPlugin


class AssetInventory(EnricherPlugin):
    name = "asset_inventory"
    description = "Adds the business owner of a host."

    def enrich(self, alert: Alert) -> dict[str, Any]:
        host = alert.entities.get("host", "")
        return {"asset_owner": lookup_owner(host)}
```

## Lifecycle

Every plugin may implement:

- `setup(context)` — called once before use;
- `teardown()` — called when the engine stops;
- `health()` — return `(ok, detail)` to report availability.

Failures are collected and reported; a broken plugin never stops the engine.

## Safety notes

- Plugins execute arbitrary Python with the privileges of the sensor. Only
  load plugins you trust.
- Keep plugin state bounded: the engine calls collectors and notifiers in its
  main loop.
- Return `Signal` and `Alert` objects rather than raw dictionaries so that
  entity identity and serialisation keep working.
