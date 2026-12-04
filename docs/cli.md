# CLI reference

The `aetherpulse` command is installed by `pip install .`. It can also be run
without installation from the repository root:

```bash
python3 -m aetherpulse --help
```

## Global options

| Option | Description |
| :--- | :--- |
| `-c, --config PATH` | Configuration file |
| `--version` | Print the version and exit |
| `-h, --help` | Print help and exit |

## Commands

### `monitor`

Run continuous monitoring.

```bash
aetherpulse monitor
aetherpulse monitor --target docker:web
aetherpulse monitor --once --report-dir ./reports --formats markdown json
aetherpulse monitor --dashboard --dashboard-host 127.0.0.1 --dashboard-port 8787
```

| Option | Description |
| :--- | :--- |
| `-t, --target` | `local`, `pid:<n>`, `docker:<name>`, `podman:<name>`, `auto`, `ns:<path>` |
| `-d, --duration` | Stop after N seconds (0 = run until interrupted) |
| `--once` | Run a single collection cycle |
| `--report-dir` | Write incident reports to this directory |
| `--summary` | Write a summary report (`-` for stdout) |
| `--formats` | `markdown`, `json` |
| `--dashboard` | Serve the live web dashboard |
| `--dashboard-host` | Bind address (default `127.0.0.1`) |
| `--dashboard-port` | Port (default `8787`) |
| `--dashboard-token` | Require a token on dashboard requests |
| `-q, --quiet` | Suppress the run summary |

### `doctor`

Check host observation capabilities. No privileges required.

### `capabilities`

Print the detailed capability profile and the resulting tier.

```bash
aetherpulse capabilities --json
```

### `selftest`

Run five synthetic attack scenarios end to end. No privileges or network
access required.

```bash
aetherpulse selftest -q
```

### `rules`

List the built-in behavioural rules.

```bash
aetherpulse rules --json
```

### `query`

SQL console over the telemetry store.

```bash
aetherpulse query "SELECT process, COUNT(*) AS n FROM signals GROUP BY process ORDER BY n DESC LIMIT 10"
aetherpulse query --tables
aetherpulse query --describe signals
aetherpulse query --nl "which processes connected to unusual ports?"
aetherpulse query --format json "..."
```

| Option | Description |
| :--- | :--- |
| `--nl QUESTION` | Natural-language query (English or Arabic) |
| `--tables` | List tables and columns |
| `--describe TABLE` | Describe one table |
| `--db PATH` | Use a specific database |
| `--limit N` | Maximum rows (default 200) |
| `--format` | `table`, `json`, `csv`, `markdown` |
| `--no-live` | Do not refresh live process/socket tables |

### `story`

Render the attack story of an incident.

```bash
aetherpulse story
aetherpulse story --incident a1b2c3 --json
```

### `evidence`

Build a hashed evidence package for an incident.

```bash
aetherpulse evidence --incident a1b2c3 --output ./evidence
```

The package contains `incident.json`, `story.md`, `timeline.md`,
`alerts.json`, `signals.jsonl`, `process_tree.txt`, `graph.dot`,
`manifest.json` and `README.txt`.

### `hunts`

List, validate and run hunts.

```bash
aetherpulse hunts
aetherpulse hunts ./my-hunts --json
```

### `plugins`

List loaded plugins and any loading errors.

```bash
aetherpulse plugins --json
```

### `graph`

Render the process/behaviour graph.

```bash
aetherpulse graph
aetherpulse graph --format dot > graph.dot
dot -Tsvg graph.dot -o graph.svg
```

### `targets`

List observable local, container and namespace targets.

```bash
aetherpulse targets --json
```

### `report`

Render stored incidents.

```bash
aetherpulse report
aetherpulse report --incident a1b2c3 --output report.md
aetherpulse report --json
```

### `inspect`

Inspect a process: memory maps, open files and environment.

```bash
aetherpulse inspect 1234
aetherpulse inspect --json
```

### `scan`

Scan files or directories with YARA rules.

```bash
aetherpulse scan ./samples
aetherpulse scan ./samples --rules ./my-rules --json
```

### `pcap`

Analyse a pcap file offline.

```bash
aetherpulse pcap capture.pcap
aetherpulse pcap capture.pcap --detect --json
```

### `baseline`

Inspect or reset the learned behavioural profile.

```bash
aetherpulse baseline
aetherpulse baseline --reset
```

### `response`

Show response playbooks and their execution history.

```bash
aetherpulse response
aetherpulse response --json
```

## Exit codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | Query or rendering error |
| `2` | Invalid input, missing database or target error |
| `130` | Interrupted with Ctrl-C |

## Automation

JSON output is clean and banner-free, so it composes with `jq`:

```bash
aetherpulse rules --json | jq '.[].name'
aetherpulse capabilities --json | jq '.tier'
aetherpulse report --json | jq '.[0]'
```
