# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Professional packaging: `pyproject.toml`, console entry point, typed package
  marker and bundled ruleset data.
- Documentation set: architecture, configuration, detections, CLI and plugins.
- Test suite covering configuration, schema, models, CLI and bundled rulesets.
- GitHub automation: CI, release workflow, Dependabot, issue and pull request
  templates.
- Project governance files: licence, contributing guide, security policy and
  code of conduct.
- Brand assets: logo and banner.

### Changed

- **Breaking:** repository now uses a standard package layout
  (`aetherpulse/aetherpulse/`).
- JSON CLI output is banner-free so it can be piped into `jq` and other tools.
- Response defaults are consistent: `mode = "alert-only"`, `enabled = false`
  and `dry_run = true`.
- `ResponseManager.dry_run()` honours `response.mode`.

### Fixed

- Duplicate `response` block in the default configuration no longer shadows
  `response.mode`.
- Duplicate `_incident_from_dict` definition in the CLI removed; stored
  incidents now restore their `story` field.
- Removed unused experimental collectors (`procevents`, `inotify`, `ptrace`).

### Removed

- Unused experimental collector modules that were never wired into the engine.

## [0.4.0] — 2026-12-04

### Added

- Canonical `Event` schema and stable entity identities
  (`boot_id:pid:start_time_ns`).
- Live causal attack graph with Patient Zero and blast radius.
- Multi-event eBPF plane: exec, fork, open, unlink, connect, ptrace, memfd and
  module load.
- Response modes (`alert-only`, `dry-run`, `enforce`) with playbooks, debouncing
  and execution records.
- Evidence packages with SHA-256 manifests.
- Attack stories and incident timelines.
- Sigma, Falco and YARA rule loaders with bundled rulesets.
- SQL query console, natural-language query (English and Arabic), hunts,
  correlation and process graph.
- Live web dashboard, Markdown/JSON reports and notifications.
- Behavioural baseline and sequence anomaly detection.

[Unreleased]: https://github.com/0xk212/aetherpulse/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/0xk212/aetherpulse/releases/tag/v0.4.0
