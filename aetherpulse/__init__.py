"""AetherPulse — Linux EDR / XDR oriented behavioural monitoring platform.

Architecture (professional layout)
----------------------------------
core/          models, config, capabilities, storage, engine
collectors/    process, network, file, kernel (perf + eBPF), pcap
detection/     rules, Sigma, Falco, behaviour, baseline, YARA
response/      automated response, evidence bundles, incident stories
analysis/      query language, NL query, hunts, correlation, inspect, intel
ui/            CLI, dashboard, notifications, reports
support/       targets, users, miniyaml, plugins, selftest
rulesets/      bundled Sigma / Falco / YARA / hunt definitions

Design goals
------------
1. Low footprint — adapts to a CPU budget; hot path stays light.
2. Isolation aware — observes containers and namespaces without requiring
   a runtime.
3. Explainable — every alert carries evidence; incidents are causal
   timelines (source → path → result) mapped toward MITRE ATT&CK.
4. Graceful degradation — eBPF → perf tracepoints → /proc sampling.
"""

__version__ = "0.4.0"

__all__ = ["__version__"]
