# Configuration

AetherPulse reads TOML. Every key has a default, so the engine runs with an
empty configuration. The default path is:

```text
$XDG_CONFIG_HOME/aetherpulse/config.toml
```

or `~/.config/aetherpulse/config.toml` when `XDG_CONFIG_HOME` is unset.
Pass `-c/--config` to use another file.

## Environment overrides

Any leaf value can be overridden with `AETHERPULSE__SECTION__KEY`. Nested keys
use double underscores, and values are coerced to booleans, integers, floats,
JSON lists/objects, or comma-separated lists.

```bash
export AETHERPULSE__CORE__DATA_DIR=/var/lib/aetherpulse
export AETHERPULSE__COLLECT__EBPF=false
export AETHERPULSE__ALERT__CHANNELS=stdout,webhook
export AETHERPULSE__RULES__NET_UNUSUAL_PORT__PORTS='[4444, 31337]'
```

## Sections

### `[core]`

| Key | Default | Description |
| :--- | :--- | :--- |
| `data_dir` | `~/.local/share/aetherpulse` | Database, reports and evidence root |
| `db_file` | `aetherpulse.db` | SQLite file name |
| `retention_hours` | `72` | Telemetry retention |
| `max_db_mb` | `128` | Size cap before pruning |
| `store_signals` | `true` | Persist raw signals |
| `store_raw_lines` | `true` | Persist raw log lines |
| `mode` | `sensor` | `sensor` or `server` |
| `agent_id` | `""` | Identity used by a future fleet bus |

### `[collect]`

Controls the collection plane. Notable keys:

| Key | Default | Description |
| :--- | :--- | :--- |
| `ebpf` | `true` | Enable the BCC plane when available |
| `ebpf_fallback` | `true` | Keep tracepoint and `/proc` collectors |
| `packet_capture` | `true` | Enable AF_PACKET capture when permitted |
| `deep_inspect` | `true` | Inspect processes flagged at `deep_inspect_severity` |
| `yara_enabled` | `true` | Scan binaries of flagged processes |
| `yara_scripts` | `true` | Scan scripts run by flagged processes |
| `pid_trigger` | `true` | Fast process-birth detection |
| `kernel_threads` | `false` | Include kernel threads |
| `ignore_loopback` | `true` | Skip loopback traffic |

### `[rules]`

Global detection switches plus one block per behavioural rule. A rule is
enabled when `rules.enabled` is true, it is not listed in `rules.disabled`,
and its own `enabled` key is true.

```toml
[rules]
enabled = true
disabled = ["net_arp_scan"]

[rules.net_port_scan]
enabled = true
threshold_ports = 12
window = 60.0
```

### `[correlate]`

| Key | Default | Description |
| :--- | :--- | :--- |
| `window` | `900.0` | Seconds in which alerts may join an incident |
| `max_incidents` | `200` | In-memory incident cap |
| `max_alerts_per_incident` | `200` | Alerts per incident cap |

### `[alert]`

| Key | Default | Description |
| :--- | :--- | :--- |
| `channels` | `["stdout"]` | `stdout`, `jsonl`, `syslog`, `webhook` |
| `min_severity` | `low` | Minimum severity to dispatch |
| `jsonl_path` | `""` | Destination for the JSONL channel |
| `syslog_address` | `/dev/log` | Syslog socket |
| `webhook_url` | `""` | Webhook endpoint |
| `webhook_token` | `""` | Bearer token for the webhook |

### `[baseline]` and `[behaviour]`

The baseline learns destinations, ports, users and processes per host. The
behaviour engine mines short event sequences and scores their surprisal.

### `[hunts]` and `[plugins]`

Hunts are scheduled SQL queries that raise alerts on a match. Plugins are
directories of Python files that extend the engine; see
[plugins.md](plugins.md).

### `[intel]`

Remote threat intelligence is disabled by default. Local feeds are always
available. Remote providers require both an explicit enable flag and a key.

### `[response]`

Automated response is **off by default**. Three modes are supported:

| Mode | Behaviour |
| :--- | :--- |
| `alert-only` | Never change the host; no actions run |
| `dry-run` | Describe and record actions without applying them |
| `enforce` | Apply actions under the playbook guards |

Playbooks are declared as data, not code. See the commented example in
[`examples/config.toml`](../examples/config.toml).

### `[limits]`

| Key | Default | Description |
| :--- | :--- | :--- |
| `cpu_percent_target` | `2.0` | Budget the governor adapts to |
| `nice` | `10` | Process niceness |
| `adaptive_interval` | `true` | Stretch the loop when over budget |
| `max_rss_mb` | `256` | Memory ceiling |

### `[report]`

| Key | Default | Description |
| :--- | :--- | :--- |
| `formats` | `["markdown", "json"]` | Default report formats |
| `output_dir` | `~/.local/share/aetherpulse/reports` | Report destination |
| `include_evidence_limit` | `20` | Evidence entries per report |

## Precedence

1. Built-in defaults
2. The TOML file
3. Environment variables

## Validation

AetherPulse validates configuration lazily and reports unusable playbooks or
rules without aborting the run. Use `aetherpulse response` and
`aetherpulse rules` to inspect what was actually loaded.
