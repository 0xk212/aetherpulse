# Documentation

AetherPulse is a kernel-aware Linux EDR/XDR sensor. These documents describe
how it is put together, how to configure it, and how to extend it.

| Document | What it covers |
| :--- | :--- |
| [Architecture](architecture.md) | Collection planes, event schema, detection pipeline, causal graph |
| [Configuration](configuration.md) | Every configuration section, defaults and environment overrides |
| [Detections](detections.md) | Built-in behavioural rules, Sigma/Falco/YARA rulesets and hunts |
| [CLI](cli.md) | Command reference with examples |
| [Plugins](plugins.md) | Writing collectors, rules, notifiers and enrichers |

## Design principles

1. **Low footprint** — the hot path adapts to a CPU budget and keeps bounded
   memory. The sensor should never be the reason a host slows down.
2. **Isolation aware** — containers and namespaces are observed through Linux
   primitives, without requiring a container runtime.
3. **Explainable** — every alert carries evidence; every incident is a causal
   timeline mapped toward MITRE ATT&CK.
4. **Graceful degradation** — eBPF → tracepoints → `/proc` sampling, with the
   same detection semantics at every tier.
5. **Safe by default** — response is opt-in, dry-run first, and fully
   auditable.
