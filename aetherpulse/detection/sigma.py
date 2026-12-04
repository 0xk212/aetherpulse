"""Sigma rule support.

Sigma is the de-facto standard for portable detection rules. This module
reads a Sigma rule, compiles its detection logic into a matcher and
exposes it as a regular :class:`aetherpulse.rules.Rule`, so a Sigma rule
behaves exactly like a built-in rule: it produces alerts with evidence,
MITRE tags and a recommendation.

Supported Sigma features:

* ``title``, ``id``, ``status``, ``description``, ``author``,
  ``references``, ``tags``, ``logsource``, ``detection``, ``fields``,
  ``falsepositives``, ``level``;
* selections with plain values, lists, and the ``contains``,
  ``startswith``, ``endswith``, ``re``, ``base64offset``, ``all``,
  ``gt``, ``lt`` and ``windash`` modifiers;
* conditions built from ``and`` / ``or`` / ``not``, parentheses, the
  ``1 of x*`` / ``all of x*`` forms and the ``|`` / ``&`` aliases;
* keyword selections (a list of strings matched against the raw text).

The field names of the Sigma standard are mapped onto the entities of
AetherPulse's signals, so a rule written for a different product still
finds the evidence here.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Alert, Severity, Signal, Stage
from ..support import miniyaml
from .rules import Rule, RuleContext

# Sigma field name -> candidate keys in the signal.
FIELD_MAP: dict[str, tuple[str, ...]] = {
    "image": ("exe", "process"),
    "imagename": ("process",),
    "processname": ("process",),
    "commandline": ("cmdline",),
    "parentcommandline": ("parent_cmdline",),
    "parentimage": ("parent_exe", "parent_process"),
    "parentprocessname": ("parent_process",),
    "parentprocessid": ("ppid",),
    "processid": ("pid",),
    "user": ("user", "uid"),
    "username": ("user",),
    "sourceip": ("src_ip",),
    "sourceport": ("src_port",),
    "destinationip": ("dst_ip",),
    "destinationhostname": ("dst_host", "dst_ip"),
    "destinationport": ("dst_port",),
    "protocol": ("proto",),
    "networkprotocol": ("proto",),
    "eventid": ("event_id",),
    "logname": ("source_file", "collector"),
    "service": ("unit", "collector"),
    "filename": ("file", "source_file"),
    "filepath": ("file", "source_file"),
    "md5": ("md5",),
    "sha1": ("sha1",),
    "sha256": ("sha256",),
    "dst_ip": ("dst_ip",),
    "src_ip": ("src_ip",),
    "dst_port": ("dst_port",),
    "src_port": ("src_port",),
    "cmdline": ("cmdline",),
    "process": ("process",),
    "pid": ("pid",),
    "ppid": ("ppid",),
    "exe": ("exe",),
    "uid": ("uid",),
    "user_name": ("user",),
}

LEVEL_SEVERITY = {
    "informational": Severity.INFO,
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

_STAGE_BY_TECHNIQUE = {
    "T1190": Stage.SOURCE,
    "T1110": Stage.SOURCE,
    "T1078": Stage.SOURCE,
    "T1566": Stage.SOURCE,
    "T1059": Stage.PATH,
    "T1105": Stage.PATH,
    "T1021": Stage.PATH,
    "T1071": Stage.PATH,
    "T1571": Stage.PATH,
    "T1041": Stage.RESULT,
    "T1567": Stage.RESULT,
    "T1098": Stage.RESULT,
    "T1543": Stage.RESULT,
    "T1547": Stage.RESULT,
    "T1053": Stage.RESULT,
}


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _values(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [value]


class SigmaError(ValueError):
    """Raised when a Sigma rule cannot be understood."""


@dataclass(slots=True)
class SigmaSpec:
    """A parsed Sigma rule."""

    title: str = ""
    id: str = ""
    status: str = "experimental"
    description: str = ""
    author: str = ""
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    logsource: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    fields: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    level: str = "medium"
    path: str = ""

    @property
    def mitre(self) -> list[str]:
        """The ATT&CK techniques referenced by the tags."""
        found: list[str] = []
        for tag in self.tags:
            if tag.startswith("attack."):
                technique = tag[len("attack."):]
                technique = technique.split(".")[0]
                if technique.startswith("t") and technique[1:].isdigit():
                    found.append(technique.upper())
        return sorted(set(found))

    @property
    def severity(self) -> Severity:
        return LEVEL_SEVERITY.get(str(self.level).lower(), Severity.MEDIUM)

    @property
    def stage(self) -> Stage:
        for technique in self.mitre:
            stage = _STAGE_BY_TECHNIQUE.get(technique)
            if stage is not None:
                return stage
        return Stage.PATH


def parse_sigma(text: str, *, path: str = "") -> SigmaSpec:
    """Parse a Sigma rule from YAML text."""
    document = miniyaml.loads(text)
    if not isinstance(document, dict):
        raise SigmaError(f"{path or 'sigma rule'}: the document is not a mapping")
    detection = document.get("detection")
    if not isinstance(detection, dict) or not detection:
        raise SigmaError(f"{path or 'sigma rule'}: missing 'detection' section")
    references = _values(document.get("references", []))
    tags = _values(document.get("tags", []))
    fields = _values(document.get("fields", []))
    falsepositives = _values(document.get("falsepositives", []))
    return SigmaSpec(
        title=str(document.get("title", "") or ""),
        id=str(document.get("id", "") or ""),
        status=str(document.get("status", "experimental") or "experimental"),
        description=str(document.get("description", "") or ""),
        author=str(document.get("author", "") or ""),
        references=[str(item) for item in references],
        tags=[str(item) for item in tags],
        logsource=dict(document.get("logsource", {}) or {}),
        detection=detection,
        fields=[str(item) for item in fields],
        falsepositives=[str(item) for item in falsepositives],
        level=str(document.get("level", "medium") or "medium"),
        path=path,
    )


def load_sigma_file(path: str | Path) -> SigmaSpec:
    """Parse a Sigma rule from a file."""
    file_path = Path(path)
    return parse_sigma(file_path.read_text(encoding="utf-8"), path=str(file_path))


# --------------------------------------------------------------------------
# matching
# --------------------------------------------------------------------------
def _field_values(signal: Signal, field_name: str) -> list[str]:
    """Every value the signal offers for a Sigma field."""
    key = field_name.lower()
    candidates = FIELD_MAP.get(key, (field_name,))
    found: list[str] = []
    for candidate in candidates:
        if candidate in signal.entities:
            found.append(_as_text(signal.entities[candidate]))
        if candidate in signal.attrs:
            found.append(_as_text(signal.attrs[candidate]))
    if not found:
        # Unknown fields fall back to the raw text, which keeps rules
        # usable even when the field does not exist in this product.
        found.append(signal.raw or "")
    return found


def _match_value(actual: str, expected: Any, modifiers: list[str]) -> bool:
    text = actual.lower()
    wanted = _as_text(expected).lower()
    if "contains" in modifiers:
        return wanted in text
    if "startswith" in modifiers:
        return text.startswith(wanted)
    if "endswith" in modifiers:
        return text.endswith(wanted)
    if "re" in modifiers:
        try:
            return re.search(str(expected), actual, re.I) is not None
        except re.error:
            return False
    if "base64offset" in modifiers:
        try:
            encoded = base64.b64encode(str(expected).encode()).decode()
        except Exception:
            return False
        return any(encoded[offset:] in text for offset in range(3))
    if "windash" in modifiers:
        return wanted.replace("-", "") in text.replace("-", "")
    if "gt" in modifiers:
        try:
            return float(actual) > float(expected)
        except (TypeError, ValueError):
            return False
    if "lt" in modifiers:
        try:
            return float(actual) < float(expected)
        except (TypeError, ValueError):
            return False
    if "all" in modifiers:
        return all(wanted in text for wanted in
                   [_as_text(item).lower() for item in _values(expected)])
    return text == wanted


def _match_field(signal: Signal, expression: str, expected: Any) -> bool:
    modifiers: list[str] = []
    if "|" in expression:
        base, _, modifier_text = expression.partition("|")
        modifiers = [item.strip().lower() for item in modifier_text.split("|") if item.strip()]
        expression = base.strip()
    actual_values = _field_values(signal, expression)
    for candidate in _values(expected):
        if isinstance(candidate, dict):
            for key, value in candidate.items():
                if not _match_field(signal, f"{expression}|{key}", value):
                    break
            else:
                return True
            continue
        for actual in actual_values:
            if _match_value(actual, candidate, modifiers):
                return True
    return False


def _match_selection(signal: Signal, selection: Any) -> bool:
    """A selection is a mapping (AND) or a list of mappings (OR)."""
    if isinstance(selection, list):
        if selection and all(isinstance(item, str) for item in selection):
            # A keyword list: every keyword must appear in the raw text.
            haystack = (signal.raw or "").lower()
            return all(item.lower() in haystack for item in selection)
        return any(_match_selection(signal, item) for item in selection)
    if not isinstance(selection, dict):
        return False
    return all(_match_field(signal, key, value) for key, value in selection.items())


class _Condition:
    """A compiled Sigma condition."""

    def __init__(self, expression: str, selections: dict[str, Any]) -> None:
        self.expression = expression
        self.selections = selections
        self.tree = self._parse(expression)

    # -- parsing -----------------------------------------------------------
    def _parse(self, expression: str) -> Any:
        tokens = self._tokenise(expression)
        self._tokens = tokens
        self._index = 0
        node = self._parse_or()
        if self._index != len(self._tokens):
            raise SigmaError(f"cannot parse condition: {expression}")
        return node

    @staticmethod
    def _tokenise(expression: str) -> list[str]:
        text = expression.replace("|", " or ").replace("&", " and ")
        text = text.replace("(", " ( ").replace(")", " ) ")
        return [token for token in text.split() if token]

    def _peek(self) -> str | None:
        if self._index < len(self._tokens):
            return self._tokens[self._index]
        return None

    def _next(self) -> str:
        token = self._tokens[self._index]
        self._index += 1
        return token

    def _parse_or(self) -> Any:
        node = self._parse_and()
        while self._peek() == "or":
            self._next()
            node = ("or", node, self._parse_and())
        return node

    def _parse_and(self) -> Any:
        node = self._parse_unary()
        while self._peek() == "and":
            self._next()
            node = ("and", node, self._parse_unary())
        return node

    def _parse_unary(self) -> Any:
        token = self._peek()
        if token == "not":
            self._next()
            return ("not", self._parse_unary())
        if token == "(":
            self._next()
            node = self._parse_or()
            if self._peek() == ")":
                self._next()
            return node
        return self._parse_selection()

    def _parse_selection(self) -> Any:
        token = self._next()
        lowered = token.lower()
        # "1 of selection*" / "all of selection*"
        if lowered in ("1", "all", "any") and self._peek() == "of":
            self._next()
            name = self._next()
            wildcard = name.endswith("*")
            base = name[:-1] if wildcard else name
            names = [key for key in self.selections
                     if (key.startswith(base) if wildcard else key == base)]
            if not names:
                raise SigmaError(f"condition refers to unknown selection '{name}'")
            kind = "all" if lowered == "all" else "any"
            node = ("all",) if kind == "all" else ("any",)
            for name in names:
                node = ("and", node, ("sel", name)) if kind == "all" else ("or", node, ("sel", name))
            return node
        if token not in self.selections:
            raise SigmaError(f"condition refers to unknown selection '{token}'")
        return ("sel", token)

    # -- evaluation --------------------------------------------------------
    def evaluate(self, signal: Signal) -> bool:
        return self._eval(self.tree, signal)

    def _eval(self, node: Any, signal: Signal) -> bool:
        kind = node[0]
        if kind == "sel":
            return _match_selection(signal, self.selections[node[1]])
        if kind == "and":
            return self._eval(node[1], signal) and self._eval(node[2], signal)
        if kind == "or":
            return self._eval(node[1], signal) or self._eval(node[2], signal)
        if kind == "not":
            return not self._eval(node[1], signal)
        if kind == "all":
            return True
        if kind == "any":
            return False
        return False


class SigmaMatcher:
    """Matches signals against a parsed Sigma rule."""

    def __init__(self, spec: SigmaSpec) -> None:
        self.spec = spec
        detection = spec.detection
        condition_text = detection.get("condition")
        selections = {key: value for key, value in detection.items() if key != "condition"}
        if not selections:
            raise SigmaError(f"{spec.path or spec.title}: no selections defined")
        if condition_text is None:
            condition_text = "selection" if "selection" in selections else next(iter(selections))
        if isinstance(condition_text, list):
            condition_text = " or ".join(str(item) for item in condition_text)
        self.selections = selections
        self.condition = _Condition(str(condition_text), selections)

    def matches(self, signal: Signal) -> bool:
        return self.condition.evaluate(signal)

    def evidence(self, signal: Signal) -> list[dict[str, Any]]:
        """The fields that made the rule fire."""
        items: list[dict[str, Any]] = []
        for name, selection in self.selections.items():
            if not _match_selection(signal, selection):
                continue
            items.append({
                "kind": "sigma_selection",
                "name": name,
                "selection": selection if isinstance(selection, (str, int, float, bool)) else str(selection),
            })
        if not items:
            items.append({"kind": "sigma_match", "name": "condition",
                          "selection": self.condition.expression})
        return items


class SigmaRule(Rule):
    """A Sigma rule exposed as a regular AetherPulse rule."""

    def __init__(self, context: RuleContext, spec: SigmaSpec) -> None:
        super().__init__(context)
        self.spec = spec
        self.matcher = SigmaMatcher(spec)
        self.name = f"sigma_{spec.id}" if spec.id else "sigma_rule"
        self.severity = spec.severity
        self.stage = spec.stage
        self.description = spec.description or spec.title
        self.recommendation = (
            "Review the matched activity, capture the offending binary and "
            "correlate the surrounding timeline."
        )
        self.mitre = tuple(spec.mitre)
        self._seen: set[str] = set()

    def reset(self) -> None:
        self._seen = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        if not self.matcher.matches(signal):
            return None
        key = signal.id
        if key in self._seen:
            return None
        self._seen.add(key)
        alert = self.alert(
            signal,
            self.spec.title or self.name,
            self.spec.description or self.spec.title,
            severity=self.severity,
            stage=self.stage,
            score=float(self.severity.rank) * 20.0,
            evidence=self.matcher.evidence(signal),
        )
        alert.mitre = list(self.spec.mitre)
        return alert


def build_sigma_rules(context: RuleContext, paths: Iterable[str | Path]) -> tuple[list[SigmaRule], list[str]]:
    """Load every Sigma rule below the given directories."""
    rules: list[SigmaRule] = []
    errors: list[str] = []
    for base in paths:
        root = Path(base).expanduser()
        if not root.exists():
            continue
        candidates = sorted(root.rglob("*.yml")) + sorted(root.rglob("*.yaml"))
        for candidate in candidates:
            try:
                spec = load_sigma_file(candidate)
                rules.append(SigmaRule(context, spec))
            except (SigmaError, YamlErrorAlias, OSError) as exc:
                errors.append(f"{candidate}: {exc}")
    return rules, errors


# ``miniyaml`` raises its own error type; keep the import local so the
# public API of this module stays small.
YamlErrorAlias = miniyaml.YamlError
