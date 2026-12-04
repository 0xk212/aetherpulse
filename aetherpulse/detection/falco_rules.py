"""A Falco-style rule language.

Falco made runtime security programmable by giving operators a small
declarative language: a rule has a *condition* over named fields, and
the fields are filled in by the event source. Rules can share *macros*
(reusable conditions) and *lists* (reusable value sets), which is what
makes a ruleset maintainable.

AetherPulse adopts the same ideas and keeps the same spirit:

```yaml
- macro: shell_binaries
  condition: proc.name in (sh, bash, dash, zsh, ksh)

- list: downloader_binaries
  items: [curl, wget, fetch]

- rule: Shell Downloaded And Executed A Payload
  desc: A shell ran a downloader and piped the result into an interpreter
  condition: >
    evt.type in (process_start, process_exec) and
    proc.name in (shell_binaries) and
    proc.cmdline contains "curl" and
    proc.cmdline contains "| sh"
  output: "download and execute in %proc.name% (%proc.pid%)"
  priority: CRITICAL
  tags: [T1105, T1059, mitre_execution]
  enabled: true
```

The fields are resolved against a signal, and the process lineage is
exposed through ``proc.aname`` (the ancestor names) exactly like Falco
does it, so a rule can say "the parent of this process is sshd".
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import Alert, Severity, Signal, Stage
from ..support import miniyaml
from .rules import Rule, RuleContext

#: Falco priority -> AetherPulse severity.
PRIORITY_SEVERITY = {
    "EMERGENCY": Severity.CRITICAL,
    "ALERT": Severity.CRITICAL,
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "NOTICE": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "DEBUG": Severity.INFO,
}

#: How a signal is projected onto the Falco field names.
FIELD_MAP: dict[str, tuple[str, ...]] = {
    "evt.type": ("action",),
    "evt.category": ("category",),
    "evt.raw": ("raw",),
    "proc.name": ("process",),
    "proc.cmdline": ("cmdline",),
    "proc.exe": ("exe",),
    "proc.pid": ("pid",),
    "proc.ppid": ("ppid",),
    "proc.parent.name": ("parent_process",),
    "proc.parent.exe": ("parent_exe",),
    "proc.parent.cmdline": ("parent_cmdline",),
    "user.name": ("user",),
    "user.uid": ("uid",),
    "fd.name": ("file",),
    "fd.ip": ("dst_ip",),
    "fd.cip": ("src_ip",),
    "fd.port": ("dst_port",),
    "fd.sport": ("src_port",),
    "fd.proto": ("proto",),
    "container.id": ("container",),
    "dns.query": ("dns_query",),
}

_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lparen>\()
      | (?P<rparen>\))
      | (?P<comma>,)
      | (?P<op>==|!=|>=|<=|=~|contains|icontains|startswith|istartswith|
                   endswith|iendswith|intersects|pmatch|regex|notexists|exists|
                   contains|notcontains|notstartswith|notendswith|
                   in|notin|=|>|<)
      | (?P<string>"[^"]*"|'[^']*')
      | (?P<number>-?\d+)
      | (?P<word>[A-Za-z_][A-Za-z0-9_.\[\]*]*)
    )""",
    re.VERBOSE,
)


class RuleLanguageError(ValueError):
    """Raised when a rule cannot be parsed or compiled."""


@dataclass(slots=True)
class Token:
    kind: str
    value: str


def tokenize(text: str) -> list[Token]:
    """Split a condition into tokens."""
    tokens: list[Token] = []
    position = 0
    while position < len(text):
        match = _TOKEN_RE.match(text, position)
        if not match:
            if text[position].isspace():
                position += 1
                continue
            raise RuleLanguageError(f"cannot tokenize at {text[position:position + 20]!r}")
        position = match.end()
        for kind in ("lparen", "rparen", "comma", "op", "string", "number", "word"):
            value = match.group(kind)
            if value is not None:
                if kind == "string":
                    value = value[1:-1]
                tokens.append(Token(kind, value))
                break
    return tokens


# --------------------------------------------------------------------------
# the AST
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Node:
    """Base class of the condition tree."""

    def evaluate(self, context: dict[str, Any]) -> bool:
        raise NotImplementedError


@dataclass(slots=True)
class And(Node):
    left: Node
    right: Node

    def evaluate(self, context: dict[str, Any]) -> bool:
        return self.left.evaluate(context) and self.right.evaluate(context)


@dataclass(slots=True)
class Or(Node):
    left: Node
    right: Node

    def evaluate(self, context: dict[str, Any]) -> bool:
        return self.left.evaluate(context) or self.right.evaluate(context)


@dataclass(slots=True)
class Not(Node):
    inner: Node

    def evaluate(self, context: dict[str, Any]) -> bool:
        return not self.inner.evaluate(context)


@dataclass(slots=True)
class Compare(Node):
    field: str
    operator: str
    values: list[str]

    def evaluate(self, context: dict[str, Any]) -> bool:
        actual = context.get(self.field)
        if self.operator in ("exists", "notexists"):
            present = actual is not None and actual != ""
            return present if self.operator == "exists" else not present
        if actual is None:
            # A missing field satisfies only the negative operators.
            return self.operator in ("notin", "notcontains", "notstartswith",
                                     "notendswith", "!=")
        text = str(actual)
        lowered = text.lower()
        wanted_values = [expected.lower() for expected in self.values]
        op = self.operator

        # -- set membership ------------------------------------------------
        if op == "in":
            return lowered in wanted_values
        if op == "notin":
            return lowered not in wanted_values
        if op == "intersects":
            # The field may itself hold a list (Falco's "proc.aname"
            # style fields); any common element is enough.
            actual_items = {part.strip().lower()
                            for part in re.split(r"[,/\s]+", lowered) if part.strip()}
            return bool(actual_items & set(wanted_values))

        # -- equality ------------------------------------------------------
        if op == "=":
            return lowered == wanted_values[0] if wanted_values else False
        if op == "==":
            return text == self.values[0] if self.values else False
        if op == "!=":
            return not (lowered == wanted_values[0]) if wanted_values else True

        # -- substring / prefix / suffix ------------------------------------
        if op in ("contains", "icontains"):
            return any(wanted in lowered for wanted in wanted_values)
        if op == "notcontains":
            return all(wanted not in lowered for wanted in wanted_values)
        if op in ("startswith", "istartswith"):
            return any(lowered.startswith(wanted) for wanted in wanted_values)
        if op == "notstartswith":
            return all(not lowered.startswith(wanted) for wanted in wanted_values)
        if op in ("endswith", "iendswith"):
            return any(lowered.endswith(wanted) for wanted in wanted_values)
        if op == "notendswith":
            return all(not lowered.endswith(wanted) for wanted in wanted_values)

        # -- ordering -------------------------------------------------------
        if op in (">", "<", ">=", "<="):
            try:
                number = float(text)
            except ValueError:
                return False
            for expected in self.values:
                try:
                    other = float(expected)
                except ValueError:
                    continue
                if op == ">" and number > other:
                    return True
                if op == "<" and number < other:
                    return True
                if op == ">=" and number >= other:
                    return True
                if op == "<=" and number <= other:
                    return True
            return False

        # -- patterns -------------------------------------------------------
        if op in ("=~", "regex"):
            for expected in self.values:
                try:
                    if re.search(expected, text, re.I):
                        return True
                except re.error:
                    continue
            return False
        if op == "pmatch":
            for expected in self.values:
                try:
                    if re.fullmatch(expected.replace("*", ".*"), text, re.I):
                        return True
                except re.error:
                    continue
            return False
        return False


@dataclass(slots=True)
class InList(Node):
    field: str
    list_name: str
    negate: bool = False

    def evaluate(self, context: dict[str, Any]) -> bool:
        values = context.get("__lists__", {}).get(self.list_name, [])
        actual = context.get(self.field)
        if actual is None:
            return False
        text = str(actual).lower()
        hit = any(str(item).lower() == text for item in values)
        return (not hit) if self.negate else hit


@dataclass(slots=True)
class MacroRef(Node):
    name: str

    def evaluate(self, context: dict[str, Any]) -> bool:
        macro = context.get("__macros__", {}).get(self.name)
        if macro is None:
            return False
        return macro.evaluate(context)


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------
class Parser:
    """A recursive descent parser for the condition language."""

    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.index = 0

    def peek(self) -> Token | None:
        if self.index < len(self.tokens):
            return self.tokens[self.index]
        return None

    def next(self) -> Token:
        if self.index >= len(self.tokens):
            raise RuleLanguageError("unexpected end of condition")
        token = self.tokens[self.index]
        self.index += 1
        return token

    def parse(self) -> Node:
        node = self.parse_or()
        if self.index != len(self.tokens):
            raise RuleLanguageError("trailing tokens in condition")
        return node

    def parse_or(self) -> Node:
        node = self.parse_and()
        while True:
            token = self.peek()
            if token is None or token.kind != "word" or token.value.lower() != "or":
                return node
            self.next()
            node = Or(node, self.parse_and())

    def parse_and(self) -> Node:
        node = self.parse_unary()
        while True:
            token = self.peek()
            if token is None or token.kind != "word" or token.value.lower() != "and":
                return node
            self.next()
            node = And(node, self.parse_unary())

    def parse_unary(self) -> Node:
        token = self.peek()
        if token is None:
            raise RuleLanguageError("unexpected end of condition")
        if token.kind == "word" and token.value.lower() == "not":
            self.next()
            return Not(self.parse_unary())
        if token.kind == "lparen":
            self.next()
            node = self.parse_or()
            closing = self.next()
            if closing.kind != "rparen":
                raise RuleLanguageError("missing ')'")
            return node
        return self.parse_comparison()

    def parse_comparison(self) -> Node:
        token = self.next()
        if token.kind != "word":
            raise RuleLanguageError(f"expected a field name, got {token.value!r}")
        field = token.value
        operator = self.next()
        if operator.kind != "op":
            raise RuleLanguageError(f"expected an operator after {field}")
        op = operator.value.lower()
        if op in ("exists", "notexists"):
            return Compare(field, op, [])
        if op in ("in", "notin"):
            opening = self.next()
            if opening.kind != "lparen":
                raise RuleLanguageError("'in' expects a parenthesised list")
            values: list[str] = []
            while True:
                item = self.next()
                if item.kind == "rparen":
                    break
                if item.kind == "comma":
                    continue
                values.append(item.value)
            if len(values) == 1 and not values[0].startswith(("'", '"')):
                # A reference to a named list.
                return InList(field, values[0], negate=(op == "notin"))
            return Compare(field, op, values)
        # A scalar right hand side.
        value = self.next()
        if value.kind not in ("string", "number", "word"):
            raise RuleLanguageError(f"expected a value after {field} {op}")
        return Compare(field, op, [value.value])


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Macro:
    name: str
    condition: str
    node: Node | None = None


@dataclass(slots=True)
class ValueList:
    name: str
    items: list[str]


@dataclass(slots=True)
class RuleSpec:
    name: str
    desc: str = ""
    condition: str = ""
    output: str = ""
    priority: str = "NOTICE"
    tags: list[str] = field(default_factory=list)
    enabled: bool = True
    maturity: str = "stable"
    source: str = ""
    node: Node | None = None


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def parse_ruleset(text: str, *, source: str = "") -> tuple[list[RuleSpec], list[Macro], list[ValueList]]:
    """Parse a Falco-style ruleset."""
    document = miniyaml.loads(text)
    if document is None:
        return [], [], []
    if isinstance(document, dict):
        document = [document]
    rules: list[RuleSpec] = []
    macros: list[Macro] = []
    lists: list[ValueList] = []
    for entry in document:
        if not isinstance(entry, dict):
            continue
        if "macro" in entry:
            macros.append(Macro(name=str(entry["macro"]),
                                condition=str(entry.get("condition", ""))))
            continue
        if "list" in entry:
            lists.append(ValueList(name=str(entry["list"]),
                                   items=_as_list(entry.get("items"))))
            continue
        if "rule" not in entry:
            continue
        rules.append(RuleSpec(
            name=str(entry["rule"]),
            desc=str(entry.get("desc", "") or ""),
            condition=str(entry.get("condition", "") or ""),
            output=str(entry.get("output", "") or ""),
            priority=str(entry.get("priority", "NOTICE") or "NOTICE").upper(),
            tags=_as_list(entry.get("tags")),
            enabled=bool(entry.get("enabled", True)),
            maturity=str(entry.get("maturity", "stable") or "stable"),
            source=source,
        ))
    return rules, macros, lists


def expand_macros(condition: str, macros: dict[str, str],
                  _depth: int = 0) -> str:
    """Expand macro references inside a condition.

    Falco macros are reusable *conditions*, and the natural way to use
    them is to write the macro name where a condition is expected::

        condition: evt.type = execve and shell_binary

    The expansion happens on the text before parsing, which means that
    macros may reference other macros and that the operator precedence
    stays predictable - every expansion is wrapped in parentheses.
    """
    if not condition or _depth > 8:
        return condition
    result = condition
    changed = False
    for name, body in macros.items():
        pattern = re.compile(r"(?<![\w.])" + re.escape(name) + r"(?![\w.])")
        if not pattern.search(result):
            continue
        # A macro whose body is only a field name would be ambiguous
        # with a field reference, so it is expanded too - Falco does
        # the same and relies on the field never being named like a
        # macro.
        replacement = f"({body})" if body else "()"
        result = pattern.sub(replacement, result)
        changed = True
    if not changed:
        return result
    return expand_macros(result, macros, _depth + 1)


def compile_ruleset(rules: list[RuleSpec], macros: list[Macro],
                    lists: list[ValueList],
                    warnings: list[str] | None = None) -> None:
    """Compile every condition, resolving macros and lists.

    Macros are expanded textually before parsing, so a macro can be
    used wherever a condition is expected. Lists are resolved at compile
    time; a name that is not a known list is treated as a literal value
    (so ``evt.type in (flow_new)`` keeps working) and reported as a
    warning so a typo does not silently disable a rule.
    """
    macro_map: dict[str, str] = {}
    for macro in macros:
        macro_map[macro.name] = macro.condition
    list_map = {item.name: item.items for item in lists}

    def resolve(node: Node) -> Node:
        if isinstance(node, And):
            return And(resolve(node.left), resolve(node.right))
        if isinstance(node, Or):
            return Or(resolve(node.left), resolve(node.right))
        if isinstance(node, Not):
            return Not(resolve(node.inner))
        if isinstance(node, InList):
            if node.list_name in list_map:
                return node
            # Not a list: treat it as a literal value and warn.
            if warnings is not None:
                warnings.append(
                    f"unknown list '{node.list_name}' - treated as a literal value")
            return Compare(node.field, "notin" if node.negate else "in",
                           [node.list_name])
        return node

    for rule in rules:
        try:
            expanded = expand_macros(rule.condition, macro_map)
            node = Parser(tokenize(expanded)).parse()
        except RuleLanguageError as exc:
            raise RuleLanguageError(f"rule '{rule.name}': {exc}") from exc
        rule.node = resolve(node)


def signal_context(signal: Signal, ancestors: Iterable[str] = ()) -> dict[str, Any]:
    """Project a signal onto the Falco field names."""
    context: dict[str, Any] = {}
    flat: dict[str, Any] = {}
    flat.update(signal.entities)
    flat.update(signal.attrs)
    flat["action"] = signal.action
    flat["category"] = signal.category
    flat["raw"] = signal.raw
    for field_name, keys in FIELD_MAP.items():
        for key in keys:
            if key in flat and flat[key] not in (None, ""):
                context[field_name] = flat[key]
                break
    names = list(ancestors)
    if names:
        context["proc.aname"] = names
        context["proc.apid"] = flat.get("ppid", "")
    return context


class FalcoRule(Rule):
    """A Falco-style rule exposed as an AetherPulse rule."""

    categories = ("process", "network", "log")

    def __init__(self, context: RuleContext, spec: RuleSpec,
                 macros: dict[str, Any] | None = None,
                 lists: dict[str, list[str]] | None = None) -> None:
        super().__init__(context)
        self.spec = spec
        self.name = f"falco_{_slug(spec.name)}"
        self.severity = PRIORITY_SEVERITY.get(spec.priority, Severity.MEDIUM)
        self.stage = Stage.PATH
        self.description = spec.desc or spec.name
        self.recommendation = "Review the process tree and the network activity around this event."
        self.mitre = tuple(tag for tag in spec.tags
                           if tag.upper().startswith("T") and tag[1:].isdigit())
        self._macros = macros or {}
        self._lists = lists or {}
        self._seen: set[str] = set()
        self._node = spec.node

    def reset(self) -> None:
        self._seen = set()

    def evaluate(self, signal: Signal) -> Alert | None:
        if not self.spec.enabled:
            return None
        context = signal_context(signal)
        context["__macros__"] = self._macros
        context["__lists__"] = self._lists
        if self._node is None or not self._node.evaluate(context):
            return None
        key = signal.id
        if key in self._seen:
            return None
        self._seen.add(key)
        if len(self._seen) > 10_000:
            self._seen.clear()
        output = _render_output(self.spec.output, context)
        alert = self.alert(
            signal,
            self.spec.name,
            self.spec.desc or output or self.spec.name,
            severity=self.severity,
            stage=self.stage,
            score=float(self.severity.rank) * 20.0,
            evidence=[{"kind": "falco_condition", "name": self.spec.name,
                       "selection": self.spec.condition},
                      {"kind": "falco_output", "name": "output",
                       "selection": output or self.spec.desc}],
        )
        if self.mitre:
            alert.mitre = list(self.mitre)
        return alert


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _render_output(template: str, context: dict[str, Any]) -> str:
    """Fill ``%field%`` placeholders in a rule output."""
    if not template:
        return ""

    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        value = context.get(key)
        if value is None:
            return match.group(0)
        if isinstance(value, list):
            return "/".join(str(item) for item in value)
        return str(value)

    return re.sub(r"%([\w.]+)%", replace, template)


def load_ruleset(directory: str | Path) -> tuple[list[RuleSpec], list[Macro], list[ValueList], list[str]]:
    """Load every rules file of a directory."""
    root = Path(directory).expanduser()
    rules: list[RuleSpec] = []
    macros: list[Macro] = []
    lists: list[ValueList] = []
    errors: list[str] = []
    if not root.exists():
        return rules, macros, lists, errors
    for path in sorted(list(root.glob("*.yaml")) + list(root.glob("*.yml"))):
        try:
            text = path.read_text(encoding="utf-8")
            file_rules, file_macros, file_lists = parse_ruleset(text, source=str(path))
        except (OSError, miniyaml.YamlError, RuleLanguageError) as exc:
            errors.append(f"{path}: {exc}")
            continue
        rules.extend(file_rules)
        macros.extend(file_macros)
        lists.extend(file_lists)
    return rules, macros, lists, errors
