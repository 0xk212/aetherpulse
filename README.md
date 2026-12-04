<div align="center">

<img src="assets/banner.svg" alt="AetherPulse — kernel-aware Linux EDR/XDR sensor" width="100%">

<br>

**A kernel-aware Linux EDR / XDR sensor for behavioural monitoring, detection, and incident response.**

[![CI](https://github.com/0xk212/aetherpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/0xk212/aetherpulse/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-22c55e.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux-0ea5e9?logo=linux&logoColor=white)](#requirements)
[![Lint](https://img.shields.io/badge/lint-ruff-46a2f1.svg)](https://github.com/astral-sh/ruff)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-zero-8b5cf6.svg)](#requirements)

[Overview](#overview) · [Features](#features) · [Architecture](#architecture) · [Install](#installation) · [Quick start](#quick-start) · [CLI](#cli-reference) · [Docs](docs/) · [Contributing](CONTRIBUTING.md)

</div>

---

## Overview

**AetherPulse** is a portable, self-contained Linux security sensor. It turns
low-level host telemetry into explainable incidents: every alert carries
evidence, every incident is a causal timeline (`source → path → result`), and
every finding is mapped toward **MITRE ATT&CK**.

It is built for analysts and defenders who need visibility on hosts where
installing a heavyweight agent is not an option. AetherPulse runs with the
Python standard library alone and **degrades gracefully** through four
observation tiers:

| Tier | Backend | Typical requirement |
| :--- | :--- | :--- |
| **Full** | eBPF (BCC) + packet capture | `CAP_BPF` / `CAP_NET_RAW`, root |
| **Enhanced** | Kernel tracepoints, audit netlink, `/proc` | `CAP_AUDIT_*` or unprivileged |
| **Privileged** | Process, socket and log sampling | Regular user |
| **Unprivileged** | Best-effort `/proc` + journal sampling | No privileges |

> AetherPulse always works without root. Higher tiers simply add fidelity.

## Features

- **Kernel-aware collection** — eBPF programs for `exec`, `fork`, `open`,
  `unlink`, `connect`, `ptrace`, `memfd_create` and module loads, with
  automatic fallback to tracepoints, audit netlink and `/proc` sampling.
- **Behavioural detection** — 23 stateful rules covering scans, beacons,
  exfiltration, DNS tunnelling, ARP spoofing, brute force, suspicious process
  chains, injection and more.
- **Rules-as-data** — bundled **Sigma**, **Falco**, **YARA** and hunt
  rulesets, plus support for your own directories and Python plugins.
- **Causal attack graph** — stable entity identities
  (`boot_id:pid:start_time_ns`) feed a live graph that identifies
  **Patient Zero** and computes **blast radius**.
- **Explainable incidents** — correlation produces a narrative timeline and
  an attack story instead of a flat alert list.
- **DFIR-ready output** — evidence packages with hashed manifests, Markdown
  and JSON reports, and a live web dashboard.
- **Safe by default** — response is off; dry-run and alert-only modes are the
  default. Every action is recorded and reversible where possible.
- **Analyst console** — SQL over stored telemetry, natural-language queries
  (English and Arabic), scheduled hunts, and a Graphviz-friendly process graph.
- **Zero runtime dependencies** — the standard library only. `bcc` is an
  optional accelerator, never a requirement.

## Live dashboard

<p align="center">
  <img src="assets/dashboard.jpeg" alt="AetherPulse live dashboard showing an incident, its attack story and recent alerts" width="88%">
</p>

The dashboard is served by the Python standard library — no Node.js, no
bundler and no external service. It renders the current tier, resource usage,
active incidents, their attack stories, recent alerts and live SQL access.

```bash
aetherpulse monitor --dashboard --dashboard-port 8787
```

## Architecture

```mermaid
flowchart LR
    subgraph Collect
        A[eBPF / BCC] --> E[Event normaliser]
        B[Tracepoints + audit] --> E
        C[/proc + sockets + logs] --> E
        D[AF_PACKET / pcap] --> E
    end

    E --> S[(Canonical Event schema<br/>stable entity IDs)]
    S --> R[Detection plane<br/>Sigma · Falco · YARA · behavioural]
    R --> G[Causal attack graph<br/>Patient Zero · blast radius]
    G --> I[Correlation → Incident]
    I --> T[Attack story + timeline]
    I --> DB[(SQLite store<br/>bounded, WAL)]
    I --> X[Response + evidence]
    T --> U[CLI · dashboard · reports]
    DB --> Q[SQL / NL query · hunts]
```

<details>
<summary><strong>Project layout</strong></summary>

```text
aetherpulse/
├── aetherpulse/            # importable package
│   ├── core/               # models, config, schema, capabilities, storage, engine
│   ├── collectors/         # eBPF, tracepoints, /proc, logs, pcap, lineage
│   ├── detection/          # rules, Sigma, Falco, behaviour, baseline, YARA
│   ├── response/           # playbooks, evidence bundles, incident stories
│   ├── analysis/           # query, NL query, hunts, correlation, graph, intel
│   ├── ui/                 # CLI, dashboard, notifications, reports
│   ├── support/            # targets, users, YAML, plugins, self-test
│   └── rulesets/           # bundled Sigma / Falco / YARA / hunt definitions
├── docs/                   # architecture, configuration, detection, CLI
├── examples/               # ready-to-use configuration
├── tests/                  # unit and integration tests
└── assets/                 # logo and banner
```

</details>

## Requirements

- **Linux** (kernel 4.18+ recommended; 5.8+ for the eBPF tier)
- **Python 3.11+**
- No third-party runtime dependencies
- Optional: `bcc` for the full eBPF plane, `graphviz` for DOT rendering

## Installation

### From source (recommended)

```bash
git clone https://github.com/0xk212/aetherpulse.git
cd aetherpulse

python3 -m venv .venv
source .venv/bin/activate

pip install -e .
```

### Isolated CLI install

```bash
pipx install .
```

### Optional eBPF acceleration

```bash
pip install -e ".[ebpf]"     # requires a BCC-capable system
```

Verify the installation:

```bash
aetherpulse --version
aetherpulse doctor
```

## Quick start

```bash
# 1. Inspect what this host allows
aetherpulse doctor
aetherpulse capabilities

# 2. Run the built-in detection simulation (no privileges required)
aetherpulse selftest

# 3. Start monitoring
aetherpulse monitor

# 4. Start monitoring with the live dashboard
aetherpulse monitor --dashboard --dashboard-port 8787
```

Example `doctor` output:

```text
CHECK                        STATUS   DETAIL
--------------------------------------------------------------------------------
/proc readable               OK       /proc
network namespace isolation  OK       net:[4026531840]
journalctl available         OK       /usr/bin/journalctl
docker CLI                   NO       missing
unshare available            OK       /usr/bin/unshare
root privileges              OK       euid=1000
/proc/net/tcp readable       OK       tcp tables
foreign namespaces           OK       12 found

AetherPulse needs no external dependencies. Docker/Podman are optional:
targets can be observed through their Linux namespaces directly.
```

## CLI reference

| Command | Purpose |
| :--- | :--- |
| `aetherpulse monitor` | Continuous monitoring with adaptive CPU budget |
| `aetherpulse doctor` | Check host observation capabilities |
| `aetherpulse capabilities` | Detailed capability and tier profile |
| `aetherpulse selftest` | Run synthetic attack scenarios end to end |
| `aetherpulse rules` | List the built-in detection rules |
| `aetherpulse query` | SQL console over stored telemetry (osquery style) |
| `aetherpulse query --nl "..."` | Ask a question in English or Arabic |
| `aetherpulse hunts` | List, validate and run scheduled hunts |
| `aetherpulse story` | Generate the attack story of an incident |
| `aetherpulse evidence` | Build a hashed DFIR evidence package |
| `aetherpulse report` | Render stored incidents as Markdown or JSON |
| `aetherpulse graph` | Render the process/behaviour graph (table or DOT) |
| `aetherpulse inspect` | Inspect a process: memory maps, files, environment |
| `aetherpulse scan` | Scan files or directories with YARA rules |
| `aetherpulse pcap` | Analyse a pcap file offline (no privileges) |
| `aetherpulse targets` | List observable local, container and namespace targets |
| `aetherpulse baseline` | Inspect or reset the learned behavioural profile |
| `aetherpulse plugins` | List loaded plugins and their errors |
| `aetherpulse response` | Show response playbooks and execution history |

Most commands accept `--json` for machine-readable output. JSON mode never
prints the banner, so it composes cleanly with `jq` and automation.

### Examples

```bash
# Observe a specific container through its Linux namespace
aetherpulse monitor --target docker:web

# Single cycle with Markdown + JSON incident reports
aetherpulse monitor --once --report-dir ./reports --formats markdown json

# SQL over the telemetry store
aetherpulse query "SELECT process, COUNT(*) AS n FROM signals GROUP BY process ORDER BY n DESC LIMIT 10"

# Natural-language query
aetherpulse query --nl "which processes opened connections to unusual ports?"

# Offline pcap triage with payload detection
aetherpulse pcap capture.pcap --detect

# YARA scan
aetherpulse scan /tmp/samples --json
```

## Configuration

Configuration is TOML. Every value has a safe default, so an empty file is a
valid configuration. Environment variables override any leaf with the
`AETHERPULSE__SECTION__KEY` pattern:

```bash
export AETHERPULSE__CORE__DATA_DIR=/var/lib/aetherpulse
export AETHERPULSE__RULES__NET_PORT_SCAN__THRESHOLD_PORTS=20
export AETHERPULSE__ALERT__CHANNELS=stdout,webhook
```

Minimal `config.toml`:

```toml
[core]
data_dir = "/var/lib/aetherpulse"
mode = "sensor"            # sensor | server
retention_hours = 72

[collect]
ebpf = true
packet_capture = true
deep_inspect = true

[rules]
enabled = true
sigma_enabled = true
falco_enabled = true

[response]
mode = "alert-only"        # alert-only | dry-run | enforce
enabled = false
dry_run = true

[limits]
cpu_percent_target = 2.0
max_rss_mb = 256
```

See [`examples/config.toml`](examples/config.toml) for a fully commented
starting point and [`docs/configuration.md`](docs/configuration.md) for the
complete reference.

## Detection coverage

| Plane | Rules | Examples |
| :--- | ---: | :--- |
| Behavioural | 23 | port/vertical scan, beaconing, exfiltration, DNS tunnel, ARP spoof, brute force, process injection |
| Sigma | 9 | reverse shell, download-piped-to-shell, credential access, history tampering, persistence |
| Falco | 17 | container shell, crypto miner, tunnelling tool, raw packet tool, log tampering |
| YARA | 29 | reverse shells, miners, webshells, credential dumping, SSH key theft, container escape |
| Hunts | 6 | scheduled SQL hunts for C2 ports, credential reads, persistence, DNS anomalies |

The engine also learns a **behavioural baseline** per host and flags volume
outliers and sequence anomalies that no static rule describes.

## Incident workflow

```text
Signal ──► Rule ──► Alert ──► Correlator ──► Incident ──► Story ──► Evidence
                                      │
                                      └──► Causal graph (Patient Zero, blast radius)
```

1. **Detect** — a rule emits an alert with its evidence.
2. **Correlate** — related alerts collapse into one incident with a
   `source → path → result` timeline.
3. **Explain** — the story builder renders a readable attack narrative.
4. **Preserve** — the evidence builder writes a hashed manifest of artefacts.
5. **Respond** — playbooks run only when explicitly enabled, and only in the
   configured mode.

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

make lint        # ruff
make test        # pytest
make coverage    # pytest + coverage report
make build       # sdist + wheel
make check       # lint + test + build
```

The test suite needs no root and no network:

```bash
pytest -q
```

## Roadmap

- [x] Canonical event schema and causal attack graph
- [ ] Agent/server streaming bus and tiered storage
- [ ] LSM prevent-mode policies and XDP/TC path
- [ ] Fleet hunting and signed rulesets
- [ ] Autonomous containment with automatic rollback
- [ ] SOC-grade web console

## Security and responsible use

AetherPulse is a **defensive** security tool. Use it only on systems you own or
are explicitly authorised to monitor. Some collectors observe process memory,
network traffic and authentication logs; make sure your use complies with
local law and organisational policy.

Please report vulnerabilities privately — see [`SECURITY.md`](SECURITY.md).
Do not open a public issue for a security problem.

## Contributing

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before opening a pull request.
Good first issues are labelled `good first issue`.

## License

Released under the [MIT License](LICENSE).  
Copyright © 2026 [0xk212](https://github.com/0xk212).

<div align="center">
<sub>Built for defenders who need answers, not just alerts.</sub>
</div>
