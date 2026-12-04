# Contributing to AetherPulse

Thank you for your interest in improving AetherPulse. This document explains
the workflow, the standards and the expectations for contributions.

## Code of conduct

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
Be respectful, assume good intent, and keep discussions technical.

## Ways to contribute

- **Bug reports** — use the bug report template and include diagnostics.
- **Detection rules** — new Sigma, Falco or YARA rules with test evidence.
- **Collectors** — new telemetry sources that fit the event schema.
- **Documentation** — fixes, examples and clearer explanations.
- **Tests** — coverage for parsers, rules and the engine loop.
- **Performance** — smaller footprint, lower CPU, bounded memory.

## Development setup

```bash
git clone https://github.com/0xk212/aetherpulse.git
cd aetherpulse

python3 -m venv .venv
source .venv/bin/activate

pip install -e ".[dev]"
```

## Before you open a pull request

```bash
ruff check aetherpulse tests
pytest -q
python -m aetherpulse selftest -q
```

All three must pass. CI runs the same commands on Python 3.11, 3.12 and 3.13.

## Style

- Python 3.11+ syntax, four-space indentation, 100-column soft limit.
- Type hints on public functions and dataclasses.
- Keep modules focused; prefer a new module over a 2,000-line file.
- Docstrings explain *why*, not just *what*.
- No new runtime dependency unless there is a strong reason. The standard
  library only is a core design constraint.

## Detection rules

A new rule must include:

1. A clear name, description, severity and stage (`source`, `path`, `result`).
2. Evidence in the alert — never a bare boolean verdict.
3. A test that fires the rule and a test that does not fire it on benign
   input.
4. MITRE ATT&CK references where applicable.
5. An entry in the documentation table.

Rules must be deterministic and bounded in memory. Do not perform network
calls from a rule.

## Commits

Use clear, imperative commit messages:

```text
detect: add DNS-over-HTTPS usage rule
collectors: bound the packet capture queue
docs: document the response modes
fix: avoid duplicate incident serialisation
```

Group related changes. Avoid mixing refactors with behaviour changes.

## Pull requests

- Fill in the pull request template.
- Link the issue the change addresses.
- Keep the diff reviewable; split large changes.
- Update `CHANGELOG.md` under `Unreleased`.
- Add or update tests and documentation.

## Security

Never open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contribution is licensed under the
[MIT License](LICENSE).
