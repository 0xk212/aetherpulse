# Detections

AetherPulse ships four rule languages plus scheduled hunts. All of them are
plain files under `aetherpulse/rulesets/`, and all of them can be extended
without modifying the engine.

## Behavioural rules (23)

These are stateful Python rules that consume normalised signals. They are
individually configurable under `[rules.<name>]`.

| Rule | Severity | Stage | Detects |
| :--- | :--- | :--- | :--- |
| `net_port_scan` | high | source | Many destination ports from one source in a short window |
| `net_vertical_scan` | high | source | Many hosts on the same port in a short burst |
| `net_beacon` | high | path | Repeated connections at a near-constant interval |
| `net_unusual_port` | medium | result | Connections to ports common in backdoors or tooling |
| `net_exfil_channel` | high | result | Long-lived outbound flow carrying a large volume |
| `dns_tunnel` | high | path | Long, high-entropy DNS labels |
| `net_arp_scan` | medium | source | ARP sweep across many addresses |
| `net_arp_spoof` | high | path | ARP reply claiming an address the sender does not own |
| `auth_brute_force` | high | source | Repeated authentication failures from one source |
| `auth_success_anomaly` | high | result | Success after failures, or privileged-account success |
| `log_suspicious_command` | medium | path | Download-and-execute or persistence commands in logs |
| `process_chain_anomaly` | high | path | Known malicious process ancestry |
| `exec_command_anomaly` | high | path | Dangerous command-line patterns |
| `process_injection` | critical | path | Injected or hijacked code in a process |
| `process_suspicious_artifacts` | medium | path | Artefacts unusual for the process role |
| `yara_match` | high | path | Binary matched a YARA rule |
| `dns_txt_exfil` | critical | result | Large DNS TXT payloads |
| `dns_query_anomaly` | high | path | Long, high-entropy DNS query labels |
| `payload_entropy_exfil` | high | result | Large high-entropy outbound payloads |
| `doh_usage` | medium | path | DNS-over-HTTPS use |
| `protocol_anomaly` | medium | result | Cleartext credential or TLS-on-wrong-port misuse |
| `dns_rebinding` | high | path | One hostname resolving to markedly different addresses |
| `volume_outlier` | medium | result | Traffic to a destination far above its baseline |

## Sigma (9)

| Rule | Detects |
| :--- | :--- |
| `linux_base64_exec` | Base64-encoded payload execution |
| `linux_container_spawns_shell` | Container runtime spawning a shell |
| `linux_credential_file_access` | Sensitive credential file access |
| `linux_download_piped_to_shell` | Download piped into a shell |
| `linux_history_tampering` | Shell history tampering |
| `linux_persistence_write` | Cron/service persistence writes |
| `linux_reverse_shell` | Reverse shell |
| `linux_sshd_spawns_shell` | SSH daemon spawning a shell |
| `linux_webserver_spawns_shell` | Web server spawning a shell |

Sigma rules are parsed by the built-in `detection/sigma.py` compiler and use
the same evaluation interface as the behavioural rules.

## Falco (17)

Bundled in `rulesets/falco/falco_rules.yaml`, covering shell download and
execution, temporary-directory droppers, reverse shells, encoded payloads,
persistence, credential reads, history tampering, sudo escalation, remote
shells, web-server shells, container shells, tunnelling tools, unusual ports,
raw packet tools, crypto miners, archive extraction into system paths and
long-running interpreter parents.

## YARA (29)

`rulesets/yara/aetherpulse.yar` and `artifacts.yar` cover:

- download-and-execute and reverse-shell patterns;
- encoded command lines and history tampering;
- credential dumping and SSH key theft;
- shadow-copy deletion and disabled security tools;
- persistence, shellcode injection and memory-only payloads;
- firewall bypass and container escape attempts;
- miners, cloud-credential theft, network utilities and anonymity tools;
- log tampering, cron backdoors, webshells, keylogger output and ransom notes.

YARA is evaluated by the built-in engine in `detection/yara.py`, so the `yara`
package is not required at runtime.

## Hunts (6)

Hunts are scheduled SQL queries. A hunt raises an alert when it returns rows.
The bundled hunts cover downloader pipelines, known C2 ports, credential
reads, persistence locations, reverse-shell patterns and unusual DNS labels.

Add your own in a YAML file and point `[hunts].paths` at it:

```yaml
- name: curl outside the approved scripts
  description: any downloader that is not part of the deployment
  sql: >
    SELECT ts, process, cmdline FROM signals
    WHERE category = 'process'
      AND process IN ('curl', 'wget')
      AND cmdline NOT LIKE '%/opt/deploy/%'
  severity: medium
  every: 300
  mitre: [T1105]
  enabled: true
```

## Baseline and sequence detection

The baseline learns destinations, ports, users and processes per host. The
behaviour engine mines short event sequences (up to `behaviour.max_order`) and
scores their surprisal, which catches novel chains that no static rule
describes. Both are configurable under `[baseline]` and `[behaviour]`.

## Writing a rule

A behavioural rule subclasses `Rule` and implements `evaluate(signal)`:

```python
from aetherpulse.core.models import Alert, Severity, Signal, Stage
from aetherpulse.detection.rules import Rule, RuleContext


class MyRule(Rule):
    name = "my_rule"
    description = "Detects the thing I care about."
    severity = Severity.HIGH
    stage = Stage.PATH

    def evaluate(self, signal: Signal) -> Alert | None:
        if signal.category != "process" or signal.action != "process_exec":
            return None
        if signal.entities.get("process") != "suspicious":
            return None
        return self.alert(
            signal,
            title="Suspicious process executed",
            description="A process named 'suspicious' was executed.",
        )
```

Register it in `build_rules()` or load it as a plugin rule (see
[plugins.md](plugins.md)).
