"""Scanning files with the YARA engine.

The YARA engine in :mod:`aetherpulse.yara` matches a buffer against a
set of rules. This module is the layer above it: it knows where the
rules live, it keeps the host's cost under control, and it remembers
what it has already looked at.

Two things matter for the philosophy of AetherPulse:

* **The host comes first.** A file is only read up to a configured
  limit, and a file that has already been scanned with the same
  content is not scanned again. The engine is triggered by an alert,
  so the cost is paid only when something is already suspicious.
* **A rule that cannot work must be visible.** A broken rule file is
  reported, not swallowed: a silent rule file means detections that
  quietly stop happening.
"""

from __future__ import annotations

import os
from collections import OrderedDict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .yara import (
    YaraMatch,
    YaraRule,
    YaraScanner,
    YaraSyntaxError,
    load_rules_dir,
    load_rules_file,
)

#: The rules that ship with the engine.
BUNDLED_RULES_DIR = Path(__file__).resolve().parent.parent / "rulesets" / "yara"

#: The default limit of a scanned file: 8 MiB. Bigger files are only
#: read up to this point - a payload that hides in the first bytes is
#: the normal case, and a huge file must not be dragged into memory.
DEFAULT_MAX_BYTES = 8 * 1024 * 1024

#: The severities a rule may declare in its metadata.
_SEVERITY_NAMES = ("info", "low", "medium", "high", "critical")

#: The default scope of a rule: a rule that looks at commands and at
#: scripts is only meaningful for a text file. A compiled binary holds
#: the *examples* of half of the security tools of the world, so a
#: command-shaped rule that runs against it produces noise.
DEFAULT_SCOPE = "text"

#: The scopes a rule may declare.
SCOPES = ("text", "binary", "any")


def scope_of(rule: YaraRule) -> str:
    """The scope a rule declares: text, binary or any."""
    value = str(rule.meta.get("scope", DEFAULT_SCOPE)).strip().lower()
    return value if value in SCOPES else DEFAULT_SCOPE


def severity_of(match: YaraMatch) -> str:
    """The severity a match declares, or ``medium`` when it declares none."""
    value = str(match.meta.get("severity", "")).strip().lower()
    return value if value in _SEVERITY_NAMES else "medium"


@dataclass(slots=True)
class YaraRuleSet:
    """The rules the engine scans with, and the errors of the loading."""

    rules: list[YaraRule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def __len__(self) -> int:
        return len(self.rules)

    @classmethod
    def load(cls, directories: Iterable[str | Path] = (),
             *, bundled: bool = True) -> YaraRuleSet:
        """Load the bundled rules and every directory the user points at.

        A directory that cannot be read is an error, not a silent
        absence: the analyst must know that the rules they expected are
        not running.
        """
        ruleset = cls()
        if bundled:
            ruleset._add_directory(BUNDLED_RULES_DIR)
        for entry in directories:
            path = Path(str(entry)).expanduser()
            if not path.exists():
                ruleset.errors.append(f"the rule directory {path} does not exist")
                continue
            ruleset._add_directory(path)
        return ruleset

    def _add_directory(self, path: Path) -> None:
        if not path.is_dir():
            try:
                rules = load_rules_file(path)
            except (OSError, YaraSyntaxError) as exc:
                self.errors.append(f"{path}: {exc}")
                return
            self.rules.extend(rules)
            self.sources.append(str(path))
            return
        try:
            rules = load_rules_dir(path)
        except (OSError, YaraSyntaxError) as exc:
            self.errors.append(f"{path}: {exc}")
            return
        self.rules.extend(rules)
        self.sources.append(str(path))

    def add_file(self, path: str | Path) -> None:
        """Add the rules of one file."""
        self._add_directory(Path(str(path)).expanduser())

    def scanner(self) -> YaraScanner:
        return YaraScanner(self.rules)

    def for_kind(self, kind: str) -> list[YaraRule]:
        """The rules that apply to a file of the given kind.

        The kind is ``text`` or ``binary``. A rule that declares no
        scope is a rule about commands and scripts, so it only runs
        against a text file.
        """
        return [rule for rule in self.rules
                if scope_of(rule) in ("any", kind)]


class FileScanner:
    """Scans files with a set of rules, and remembers what it saw.

    The cache is keyed by the path **and** the size and the modification
    time of the file: a binary that is replaced on disk is a different
    binary, and it has to be scanned again.
    """

    def __init__(self, ruleset: YaraRuleSet | Sequence[YaraRule],
                 *, max_bytes: int = DEFAULT_MAX_BYTES,
                 cache_size: int = 256) -> None:
        if isinstance(ruleset, YaraRuleSet):
            self.ruleset = ruleset
        else:
            self.ruleset = YaraRuleSet(rules=list(ruleset))
        self.scanner = self.ruleset.scanner()
        self.max_bytes = max(int(max_bytes), 1)
        self.cache_size = max(int(cache_size), 1)
        self._cache: OrderedDict[tuple[str, int, int, int], list[YaraMatch]] = OrderedDict()
        self._kind_scanners: dict[str, YaraScanner] = {}
        self.scans = 0
        self.cache_hits = 0

    # -- the kinds ----------------------------------------------------------
    @staticmethod
    def kind_of(data: bytes) -> str:
        """Whether a buffer looks like text or like a binary.

        A NUL byte in the first pages is the sign of a binary: a shell
        script, a log line and a configuration file do not carry one.
        """
        return "text" if b"\x00" not in data[:4096] else "binary"

    def scanner_for(self, kind: str) -> YaraScanner:
        """The scanner of one kind, built the first time it is needed."""
        scanner = self._kind_scanners.get(kind)
        if scanner is None:
            scanner = YaraScanner(self.ruleset.for_kind(kind))
            self._kind_scanners[kind] = scanner
        return scanner

    # -- the cache ----------------------------------------------------------
    @staticmethod
    def _key(path: Path) -> tuple[str, int, int] | None:
        try:
            stat = path.stat()
        except OSError:
            return None
        return (str(path), stat.st_mtime_ns, stat.st_size)

    def _remember(self, key: tuple[str, int, int, int],
                  matches: list[YaraMatch]) -> None:
        self._cache[key] = matches
        self._cache.move_to_end(key)
        while len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)

    # -- the scanning -------------------------------------------------------
    def scan_bytes(self, data: bytes, *, path: str = "",
                   kind: str = "") -> list[YaraMatch]:
        """The rules that match a buffer."""
        self.scans += 1
        if not kind:
            kind = self.kind_of(data)
        return self.scanner_for(kind).scan(data, path=path)

    def scan(self, path: str | Path, *, use_cache: bool = True,
             limit: int = 0) -> list[YaraMatch]:
        """The rules that match a file.

        The file is read up to ``max_bytes`` - or up to ``limit`` when
        the caller wants less. A file that is bigger is not an error:
        it is simply not scanned in full.
        """
        target = Path(str(path))
        key = self._key(target) if use_cache else None
        if key is not None:
            key = (key[0], key[1], key[2], int(limit))
            if key in self._cache:
                self.cache_hits += 1
                self._cache.move_to_end(key)
                return list(self._cache[key])
        with open(target, "rb") as handle:
            data = handle.read(int(limit) if limit else self.max_bytes)
        matches = self.scan_bytes(data, path=str(target))
        if key is not None:
            self._remember(key, matches)
        return list(matches)

    def scan_script(self, path: str | Path, *, limit: int = 65536,
                    require_shebang: bool = False) -> list[YaraMatch]:
        """Scan a script - a small text file.

        A binary is not a script, and it is not read further than the
        first page: the point of the scan is the content of a shell
        script, not the bytes of an executable.
        """
        target = Path(str(path))
        key = self._key(target)
        if key is not None:
            key = (key[0], key[1], key[2], int(limit))
            if key in self._cache:
                self.cache_hits += 1
                self._cache.move_to_end(key)
                return list(self._cache[key])
        try:
            with open(target, "rb") as handle:
                data = handle.read(int(limit))
        except OSError:
            return []
        if not data:
            return []
        if b"\x00" in data[:4096]:
            # A binary, not a script.
            return []
        if require_shebang and not data.startswith(b"#!"):
            return []
        self.scans += 1
        matches = self.scanner_for("text").scan(data, path=str(target))
        if key is not None:
            self._remember(key, matches)
        return list(matches)

    def scan_text(self, text: str, *, path: str = "") -> list[YaraMatch]:
        """The rules that match a piece of text."""
        self.scans += 1
        return self.scanner_for("text").scan(
            text.encode("utf-8", "replace"), path=path)

    def forget(self) -> None:
        """Empty the cache."""
        self._cache.clear()


def matches_to_dicts(matches: Sequence[YaraMatch]) -> list[dict[str, Any]]:
    """The matches in the shape the JSON output uses."""
    out: list[dict[str, Any]] = []
    for match in matches:
        entry = match.to_dict()
        entry["severity"] = severity_of(match)
        out.append(entry)
    return out


def executable_of(pid: int, proc_root: str = "/proc") -> str:
    """The path of the binary a process runs.

    The link is the only reliable source: the command line can lie and
    the process can have deleted its own binary.
    """
    try:
        return os.readlink(os.path.join(proc_root, str(pid), "exe"))
    except OSError:
        return ""
