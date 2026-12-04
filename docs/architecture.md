# Architecture

AetherPulse is organised as a set of planes that speak one canonical contract:
the **Event schema**. Every collector produces events, every detector consumes
events, and every output is derived from events and their entities.

```text
┌──────────────────────────────────────────────────────────────────────┐
│                            Collection plane                          │
│  eBPF · tracepoints · audit netlink · /proc · logs · AF_PACKET · pcap│
└───────────────────────────────┬──────────────────────────────────────┘
                                │  Signal / Event
┌───────────────────────────────▼──────────────────────────────────────┐
│                         Normalisation plane                          │
│  canonical Event · stable entity IDs · boot identity · enrichment    │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────────┐
│                          Detection plane                             │
│  behavioural rules · Sigma · Falco · YARA · baseline · sequences     │
└───────────────────────────────┬──────────────────────────────────────┘
                                │  Alert (with evidence)
┌───────────────────────────────▼──────────────────────────────────────┐
│                         Reasoning plane                              │
│  correlation · causal attack graph · Patient Zero · blast radius     │
└───────────────────────────────┬──────────────────────────────────────┘
                                │  Incident
┌───────────────────────────────▼──────────────────────────────────────┐
│                          Output plane                                │
│  story · evidence · SQL store · reports · dashboard · response       │
└──────────────────────────────────────────────────────────────────────┘
```

## Collection plane

| Collector | Source | Requirement |
| :--- | :--- | :--- |
| `ebpf` | BCC programs for exec, fork, open, unlink, connect, ptrace, memfd, module load | BCC + capabilities |
| `kernel_events` | perf tracepoints | `perf_event_paranoid` permitting |
| `collectors` | `/proc`, sockets, journal and log files | None |
| `execwatch` | fast process-birth detection via PID counter | None |
| `procscan` | process census and deep inspection triggers | None |
| `capture` | AF_PACKET raw sockets | `CAP_NET_RAW` |
| `pcap` | offline pcap parsing | None |
| `lineage` | process ancestry and ownership | None |

The engine probes the host once (`core/capabilities.py`) and enables the
strongest plane that is actually available. The fallback chain is explicit and
tested, not accidental.

## Event schema and entity identity

`core/schema.py` defines the canonical `Event` and the identity rules used by
the graph and the story engine:

| Entity | Identity |
| :--- | :--- |
| Process | `{boot_id}:{pid}:{start_time_ns}` |
| File | `{dev}:{inode}` (path as label, hash when known) |
| Socket | `{proto}:{src_ip}:{src_port}->{dst_ip}:{dst_port}` |
| User | `uid:{uid}` or `user:{name}` |
| Container | `cgroup:{cgroup_id}` or `container:{id}` |
| Host | `host:{hostname}` or `boot_id` |

Stable identities let the correlator deduplicate logical events across
collector restarts and let the causal graph connect a process to the files,
sockets and users it touched.

## Detection plane

- **Behavioural rules** are small state machines. They keep bounded state,
  emit evidence-bearing alerts, and are individually configurable.
- **Sigma** rules are compiled from YAML into the same rule interface.
- **Falco** rules are parsed by a dedicated, dependency-free parser.
- **YARA** rules are parsed and evaluated by a built-in engine, so `yara`
  itself is not a runtime dependency.
- **Baseline and sequences** learn per-host behaviour and flag volume or
  sequence anomalies that static rules cannot describe.

## Reasoning plane

`analysis/causal_graph.py` builds a live directed graph of entities and
actions. It answers two questions that matter during triage:

- **Patient Zero** — which entity first introduced the behaviour?
- **Blast radius** — which processes, files, sockets and users are reachable
  from that entity?

`analysis/correlate.py` groups alerts that share entities and time into a
single incident, and `response/story.py` renders the incident as a narrative.

## Output plane

- `core/storage.py` — SQLite with WAL, batched writes and size-based pruning.
- `response/evidence.py` — evidence packages with hashed manifests.
- `ui/report.py` — Markdown and JSON reports.
- `ui/dashboard.py` — a standard-library HTTP dashboard.
- `response/response.py` — opt-in, debounced playbooks with dry-run support.

## Failure model

AetherPulse is designed to keep running when a plane is unavailable:

- a missing capability disables only the collectors that need it;
- a malformed rule is reported and skipped, never fatal;
- the store prunes itself instead of growing without bound;
- the engine adapts its loop interval to the configured CPU budget.
