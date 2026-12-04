"""A YARA-compatible rule engine.

YARA is the lingua franca of content matching: the same rule files are
used by Elastic, Microsoft Defender, CrowdStrike, Velociraptor and
half of the malware research world. AetherPulse speaks Sigma (for
log events) and Falco-style rules (for runtime behaviour); this module
adds the third dialect, for the **content** of things.

The engine is written from scratch, with the standard library only.
It implements the parts of YARA that a behavioural engine actually
needs:

* the three string kinds - text, hexadecimal and regular expressions;
* the string modifiers - ``nocase``, ``wide``, ``ascii``, ``fullword``,
  ``xor``, ``base64``, ``base64wide`` and ``private``;
* hexadecimal strings with wildcards, the not operator, jumps and
  alternatives;
* the condition language - the boolean operators, the comparisons, the
  arithmetic, the bitwise operators, ``at``, ``in``, the ``of`` sets,
  ``for..of``, the string counters (``#a``), the offsets (``@a[1]``)
  and the lengths (``!a[1]``);
* the ``elf``, ``hash`` and ``math`` modules.

What is deliberately **not** implemented: the PE module, the external
symbol tables, the ``imports``/``exports`` machinery of a dozen
modules, and the YARA language extensions of version 4.x that have no
counterpart on a Linux host. A rule that uses them is reported as an
error at load time rather than silently matching nothing - a rule that
does not work must be visible, not invisible.

The scanner is deliberately simple: the rules are matched against a
buffer of bytes, and every match carries its offset. That is enough
for files, for the executable of a process, and for the payloads of
the packet tier.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "YaraError",
    "YaraMatch",
    "YaraRule",
    "YaraScanner",
    "YaraString",
    "YaraSyntaxError",
    "build_modules",
    "load_rules_dir",
    "load_rules_file",
    "parse_rules",
]


class YaraError(Exception):
    """Something went wrong with a YARA rule."""


class YaraSyntaxError(YaraError):
    """The rule file could not be parsed."""

    def __init__(self, message: str, line: int = 0) -> None:
        super().__init__(message if not line else f"line {line}: {message}")
        self.line = line


# --------------------------------------------------------------------------
# the tokenizer
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Token:
    kind: str
    value: Any
    pos: int
    line: int


_PUNCTUATION = "()[]{}:,.=+-*\\%&|^~<>@#!;"
# The two-character operators. The order matters: ".." must be tried
# before the single "." of the punctuation set.
_TWO_CHAR = ("<<", ">>", "<=", ">=", "==", "!=", "..")


def _line_of(source: str, pos: int) -> int:
    return source.count("\n", 0, pos) + 1


def _read_text(source: str, start: int) -> tuple[str, int]:
    """Read a double-quoted string, keeping the escapes for later."""
    i = start + 1
    out: list[str] = []
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(source[i + 1])
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise YaraSyntaxError("unterminated string", _line_of(source, start))


def _read_regex(source: str, start: int) -> tuple[str, int]:
    """Read a regular expression.

    The trailing flags (``i`` and ``s``) are left for the parser: they
    are a separate token, so that ``/foo/i`` is a regular expression
    with a flag and not a regular expression that ends in ``i``.
    """
    i = start + 1
    out: list[str] = []
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(source[i + 1])
            i += 2
            continue
        if ch == "/":
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise YaraSyntaxError("unterminated regular expression", _line_of(source, start))


def _read_brace(source: str, start: int) -> tuple[str, int]:
    """Read a hexadecimal string: everything up to the matching brace."""
    i = start + 1
    n = len(source)
    while i < n:
        if source[i] == "}":
            return source[start + 1:i], i + 1
        i += 1
    raise YaraSyntaxError("unterminated hexadecimal string", _line_of(source, start))


def _read_number(source: str, start: int) -> tuple[Any, int]:
    """Read a number, with the optional KB and MB postfixes.

    A fractional part makes the number a float: the condition language
    compares the entropy of a buffer against values like ``7.5``.
    """
    i = start
    n = len(source)
    if source.startswith(("0x", "0X"), i):
        i += 2
        digits = ""
        while i < n and source[i] in "0123456789abcdefABCDEF":
            digits += source[i]
            i += 1
        if not digits:
            raise YaraSyntaxError("malformed hexadecimal number",
                                  _line_of(source, start))
        return int(digits, 16), i
    digits = ""
    while i < n and source[i].isdigit():
        digits += source[i]
        i += 1
    if not digits:
        raise YaraSyntaxError("malformed number", _line_of(source, start))
    value: Any = int(digits)
    if i < n and source[i] == "." and i + 1 < n and source[i + 1].isdigit():
        i += 1
        fraction = ""
        while i < n and source[i].isdigit():
            fraction += source[i]
            i += 1
        value = float(f"{digits}.{fraction}")
    for suffix, factor in (("KB", 1024), ("MB", 1024 * 1024)):
        if source.startswith(suffix, i):
            value = int(value) * factor
            i += len(suffix)
            break
    return value, i


#: The keywords that produce a value. After one of them a slash is a
#: division; everywhere else a slash opens a regular expression.
_VALUE_KEYWORDS = frozenset({
    "filesize", "entrypoint", "true", "false",
})


def tokenize(source: str) -> list[Token]:
    """Turn a rule file into a list of tokens.

    The newlines are kept: they are what separates the entries of the
    ``strings`` and ``meta`` sections, and they are insignificant
    everywhere else.
    """
    tokens: list[Token] = []
    i = 0
    n = len(source)
    # A curly brace is the start of a hexadecimal string only right
    # after a string definition; everywhere else it opens the body of a
    # rule.
    expecting_value = False
    previous_kind = ""
    previous_value = ""
    pending_newline = False

    def emit(kind: str, value: Any, pos: int) -> None:
        tokens.append(Token(kind, value, pos, _line_of(source, pos)))

    while i < n:
        ch = source[i]
        if ch == "\n":
            pending_newline = True
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if pending_newline:
            emit("newline", "\n", i)
            pending_newline = False
        if source.startswith("//", i):
            end = source.find("\n", i)
            i = n if end < 0 else end + 1
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end < 0:
                raise YaraSyntaxError("unterminated comment", _line_of(source, i))
            i = end + 2
            continue
        if ch == '"':
            value, i = _read_text(source, i)
            emit("text", value, i)
            expecting_value = False
            previous_kind, previous_value = "text", ""
            continue
        if ch == "/":
            # A slash is a division after a value and the start of a
            # regular expression everywhere else.
            after_value = previous_kind in ("number", "stringid", "text") or (
                previous_kind == "punct" and previous_value in (")", "]"))
            after_value = after_value or (
                previous_kind == "ident" and previous_value in _VALUE_KEYWORDS)
            if after_value:
                emit("punct", "/", i)
                i += 1
                previous_kind, previous_value = "punct", "/"
                continue
            value, i = _read_regex(source, i)
            emit("regex", value, i)
            expecting_value = False
            previous_kind, previous_value = "regex", ""
            continue
        if ch == "{":
            if expecting_value:
                value, i = _read_brace(source, i)
                emit("hex", value, i)
                expecting_value = False
                previous_kind, previous_value = "hex", ""
                continue
            emit("punct", "{", i)
            i += 1
            previous_kind, previous_value = "punct", "{"
            continue
        if ch == "$":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            emit("stringid", source[i:j], i)
            i = j
            previous_kind, previous_value = "stringid", ""
            continue
        if ch.isdigit():
            value, i = _read_number(source, i)
            emit("number", value, i)
            expecting_value = False
            previous_kind, previous_value = "number", ""
            continue
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            word = source[i:j]
            emit("ident", word, i)
            i = j
            expecting_value = False
            previous_kind, previous_value = "ident", word
            continue
        matched = False
        for op in _TWO_CHAR:
            if source.startswith(op, i):
                emit("punct", op, i)
                i += len(op)
                matched = True
                break
        if matched:
            expecting_value = False
            previous_kind, previous_value = "punct", op
            continue
        if ch in _PUNCTUATION:
            emit("punct", ch, i)
            i += 1
            if ch == "=" and previous_kind == "stringid":
                expecting_value = True
            else:
                expecting_value = False
            previous_kind, previous_value = "punct", ch
            continue
        raise YaraSyntaxError(f"unexpected character {ch!r}", _line_of(source, i))
    tokens.append(Token("eof", "", n, _line_of(source, n)))
    return tokens


# --------------------------------------------------------------------------
# the condition tree
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Node:
    kind: str
    args: tuple[Any, ...] = ()
    value: Any = None
    line: int = 0


# --------------------------------------------------------------------------
# the rules
# --------------------------------------------------------------------------
@dataclass(slots=True)
class YaraString:
    """One string of a YARA rule."""

    identifier: str
    kind: str                      # "text", "hex" or "regex"
    source: str
    modifiers: frozenset[str] = frozenset()
    private: bool = False
    pattern: Any = None            # the compiled bytes pattern
    #: The modifier argument: the xor range, the regex flags or the
    #: base64 alphabet, depending on the kind of the string.
    value: Any = None
    line: int = 0

    def scan(self, data: bytes) -> list[tuple[int, int]]:
        """Every match of the string, as (offset, length) pairs."""
        if self.pattern is None:
            return []
        out: list[tuple[int, int]] = []
        for match in self.pattern.finditer(data):
            out.append((match.start(), match.end() - match.start()))
        return out


@dataclass(slots=True)
class YaraRule:
    """One YARA rule."""

    name: str
    tags: tuple[str, ...] = ()
    meta: dict[str, Any] = field(default_factory=dict)
    strings: list[YaraString] = field(default_factory=list)
    condition: Node | None = None
    global_rule: bool = False
    private_rule: bool = False
    line: int = 0

    @property
    def identifiers(self) -> list[str]:
        return [string.identifier for string in self.strings]


@dataclass(slots=True)
class YaraMatch:
    """A rule that matched, and where."""

    rule: str
    tags: tuple[str, ...] = ()
    meta: dict[str, Any] = field(default_factory=dict)
    strings: dict[str, list[tuple[int, int]]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "tags": list(self.tags),
            "meta": dict(self.meta),
            "strings": {key: [list(pair) for pair in value]
                        for key, value in self.strings.items()},
        }


# --------------------------------------------------------------------------
# the string compiler
# --------------------------------------------------------------------------
_ESCAPES = {
    "\\": b"\\",
    '"': b'"',
    "r": b"\r",
    "t": b"\t",
    "n": b"\n",
    "0": b"\x00",
}


def _unescape_text(source: str) -> bytes:
    """Turn the body of a YARA text string into bytes."""
    out = bytearray()
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8", "replace"))
            i += 1
            continue
        if i + 1 >= n:
            out.append(ord("\\"))
            break
        nxt = source[i + 1]
        if nxt == "x":
            digits = source[i + 2:i + 4]
            try:
                out.append(int(digits, 16) & 0xFF)
                i += 4
                continue
            except ValueError:
                raise YaraSyntaxError(f"bad hexadecimal escape \\x{digits}") from None
        if nxt in _ESCAPES:
            out.extend(_ESCAPES[nxt])
            i += 2
            continue
        out.extend(nxt.encode("utf-8", "replace"))
        i += 2
    return bytes(out)


def _widen(data: bytes) -> bytes:
    """Interleave the bytes with zeroes, the way UTF-16 stores them."""
    out = bytearray()
    for byte in data:
        out.append(byte)
        out.append(0)
    return bytes(out)


def _widen_regex_source(source: bytes) -> bytes:
    """Turn a regular expression into its wide-character form.

    Every literal character gets a zero after it, and a literal that
    carries a quantifier is wrapped in a group so that the quantifier
    still applies to the character and not to the zero.
    """
    out = bytearray()
    i = 0
    n = len(source)
    while i < n:
        ch = source[i:i + 1]
        if ch == b"\\":
            j = i + 1
            if j < n and source[j:j + 1] == b"x":
                out.extend(source[i:j + 3])
                i = j + 3
            else:
                out.extend(source[i:j + 1])
                i = j
            out.extend(b"\\x00")
            continue
        if ch == b"[":
            j = i + 1
            if j < n and source[j:j + 1] == b"^":
                j += 1
            if j < n and source[j:j + 1] == b"]":
                j += 1
            while j < n and source[j:j + 1] != b"]":
                if source[j:j + 1] == b"\\":
                    j += 1
                j += 1
            out.extend(source[i:min(j + 1, n)])
            i = min(j + 1, n)
            continue
        if ch in b"(){}|*+?.^$":
            out.extend(ch)
            i += 1
            continue
        literal = re.escape(ch)
        i += 1
        if i < n and source[i:i + 1] in (b"*", b"+", b"?"):
            out.extend(b"(?:")
            out.extend(literal)
            out.extend(b"\\x00)")
            out.extend(source[i:i + 1])
            i += 1
        elif i < n and source[i:i + 1] == b"{":
            end = source.find(b"}", i)
            if end > 0:
                out.extend(b"(?:")
                out.extend(literal)
                out.extend(b"\\x00)")
                out.extend(source[i:end + 1])
                i = end + 1
            else:
                out.extend(literal)
                out.extend(b"\\x00")
        else:
            out.extend(literal)
            out.extend(b"\\x00")
    return bytes(out)


def _fullword_wrap(pattern: bytes) -> bytes:
    """Require the match to be delimited by non-alphanumeric bytes."""
    return b"(?<![A-Za-z0-9])" + pattern + b"(?![A-Za-z0-9])"


def _xor_variants(data: bytes, low: int = 0, high: int = 255) -> list[bytes]:
    return [bytes(byte ^ key for byte in data) for key in range(low, high + 1)]


#: The standard base64 alphabet.
BASE64_ALPHABET = (
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


def _base64_encode(data: bytes, alphabet: bytes = BASE64_ALPHABET) -> bytes:
    """The flavour of base64 that YARA uses.

    The encoder is the ordinary one - two padding characters when a
    single byte is left, one when two are - but it works on a custom
    alphabet, which is what the ``base64("...")`` modifier needs.
    """
    out = bytearray()
    index = 0
    total = len(data)
    while total - index >= 3:
        out.append(alphabet[data[index] >> 2])
        out.append(alphabet[((data[index] & 0x03) << 4) | (data[index + 1] >> 4)])
        out.append(alphabet[((data[index + 1] & 0x0F) << 2) | (data[index + 2] >> 6)])
        out.append(alphabet[data[index + 2] & 0x3F])
        index += 3
    remaining = total - index
    if remaining == 1:
        out.append(alphabet[data[index] >> 2])
        out.append(alphabet[(data[index] & 0x03) << 4])
        out.append(ord("="))
        out.append(ord("="))
    elif remaining == 2:
        out.append(alphabet[data[index] >> 2])
        out.append(alphabet[((data[index] & 0x03) << 4) | (data[index + 1] >> 4)])
        out.append(alphabet[(data[index + 1] & 0x0F) << 2])
        out.append(ord("="))
    return bytes(out)


def _base64_variants(data: bytes,
                     alphabet: bytes = BASE64_ALPHABET) -> list[bytes]:
    """The three base64 permutations of a string.

    The trick is that a base64 encoder works on three bytes at a time,
    so the encoded form of a string depends on where the string starts
    inside the three-byte block. Prepending zero, one or two bytes
    produces the three forms that can appear in a file - and then the
    characters that depend on the prepended byte, and the ones that
    depend on the bytes that follow the string, have to be trimmed
    away.

    The method is the one Lee Holmes described and that YARA follows.
    """
    out: list[bytes] = []
    for skip in (0, 1, 2):
        if skip == 1 and len(data) == 1:
            # A single byte at that alignment carries no information.
            continue
        total = skip + len(data)
        pad = (3 - (total % 3)) % 3
        encoded = _base64_encode(b"A" * skip + data, alphabet)
        leading = skip + 1 if skip else 0
        trailing = pad + 1 if pad else 0
        end = len(encoded) - trailing if trailing else len(encoded)
        candidate = encoded[leading:end]
        if candidate and candidate not in out:
            out.append(candidate)
    return out


class _HexCompiler:
    """Turns a hexadecimal string into a regular expression.

    The four constructions of the language are supported: the nibble
    wildcards (``??``, ``A?``, ``?F``), the not operator (``~00``,
    ``~A?``, ``~?F``), the jumps (``[4-6]``, ``[6]``, ``[10-]``,
    ``[-]``) and the alternatives (``( 62 B4 | 56 )``).
    """

    def __init__(self, source: str, line: int) -> None:
        self.source = source
        self.pos = 0
        self.line = line

    # -- the helpers --------------------------------------------------------
    def _skip(self) -> None:
        while self.pos < len(self.source) and self.source[self.pos].isspace():
            self.pos += 1

    def _eof(self) -> bool:
        self._skip()
        return self.pos >= len(self.source)

    def _hex_digit(self) -> int:
        self._skip()
        if self.pos >= len(self.source):
            raise YaraSyntaxError("truncated hexadecimal string", self.line)
        ch = self.source[self.pos]
        if ch not in "0123456789abcdefABCDEF":
            raise YaraSyntaxError(
                f"unexpected character {ch!r} in a hexadecimal string",
                self.line)
        self.pos += 1
        return int(ch, 16)

    @staticmethod
    def _class(values: list[int]) -> bytes:
        """A character class of byte values."""
        out = bytearray(b"(?s:[")
        for value in values:
            if value in (0x5D, 0x5C, 0x5E, 0x2D, 0x5B):
                out.extend(b"\\")
            out.append(value)
        out.extend(b"])")
        return bytes(out)

    # -- the pieces ---------------------------------------------------------
    def _byte(self) -> bytes:
        high = self._hex_digit()
        low = self._hex_digit()
        return re.escape(bytes([(high << 4) | low]))

    def _wildcard(self) -> bytes:
        """``??``, ``A?`` or ``?F``."""
        self._skip()
        if self.pos >= len(self.source):
            raise YaraSyntaxError("truncated hexadecimal string", self.line)
        first = self.source[self.pos]
        second = self.source[self.pos + 1:self.pos + 2]
        self.pos += 2
        if first == "?" and second == "?":
            return b"(?s:.)"
        if first == "?":
            # The low nibble is known, the high one is free.
            low = int(second, 16)
            return self._class([(high << 4) | low for high in range(16)])
        if second == "?":
            # The high nibble is known, the low one is free.
            high = int(first, 16)
            return self._class([(high << 4) | low for low in range(16)])
        raise YaraSyntaxError(
            f"unexpected character {first!r} in a hexadecimal string",
            self.line)

    def _not(self) -> bytes:
        """``~00``, ``~A?`` or ``~?F``."""
        self.pos += 1            # the tilde
        self._skip()
        if self.pos >= len(self.source):
            raise YaraSyntaxError("truncated hexadecimal string", self.line)
        first = self.source[self.pos]
        second = self.source[self.pos + 1:self.pos + 2]
        self.pos += 2
        if first == "?" and second == "?":
            raise YaraSyntaxError(
                "the not operator needs a value to exclude", self.line)
        if first == "?":
            low = int(second, 16)
            return self._class([value for value in range(256)
                                if (value & 0x0F) != low])
        if second == "?":
            high = int(first, 16)
            return self._class([value for value in range(256)
                                if (value >> 4) != high])
        value = int(first + second, 16)
        return self._class([byte for byte in range(256) if byte != value])

    def _jump(self) -> bytes:
        """``[4-6]``, ``[6]``, ``[10-]`` or ``[-]``."""
        self.pos += 1            # the opening bracket
        body = ""
        while self.pos < len(self.source) and self.source[self.pos] != "]":
            body += self.source[self.pos]
            self.pos += 1
        if self.pos >= len(self.source):
            raise YaraSyntaxError("unterminated jump", self.line)
        self.pos += 1            # the closing bracket
        body = body.strip()
        if "-" not in body:
            try:
                count = int(body)
            except ValueError:
                raise YaraSyntaxError(f"malformed jump [{body}]", self.line) from None
            if count < 0:
                raise YaraSyntaxError(f"malformed jump [{body}]", self.line)
            return b"(?s:.){" + str(count).encode() + b"}"
        low_text, _, high_text = body.partition("-")
        low_text = low_text.strip()
        high_text = high_text.strip()
        try:
            low = int(low_text) if low_text else 0
        except ValueError:
            raise YaraSyntaxError(f"malformed jump [{body}]", self.line) from None
        if low < 0:
            raise YaraSyntaxError(f"malformed jump [{body}]", self.line)
        if not high_text:
            # An unbounded jump: [10-] means ten bytes or more.
            return b"(?s:.){" + str(low).encode() + b",}"
        try:
            high = int(high_text)
        except ValueError:
            raise YaraSyntaxError(f"malformed jump [{body}]", self.line) from None
        if low > high:
            raise YaraSyntaxError(f"malformed jump [{body}]", self.line)
        if low == high:
            return b"(?s:.){" + str(low).encode() + b"}"
        return b"(?s:.){" + str(low).encode() + b"," + str(high).encode() + b"}"

    def _alternative(self) -> bytes:
        """``( 62 B4 | 56 | 45 ?? 67 )``."""
        self.pos += 1            # the opening parenthesis
        branches: list[bytes] = []
        current = bytearray()
        while True:
            self._skip()
            if self.pos >= len(self.source):
                raise YaraSyntaxError("unterminated alternative", self.line)
            ch = self.source[self.pos]
            if ch == ")":
                self.pos += 1
                break
            if ch == "|":
                self.pos += 1
                branches.append(bytes(current))
                current = bytearray()
                continue
            current.extend(self._item())
        branches.append(bytes(current))
        return b"(?:" + b"|".join(branches) + b")"

    def _item(self) -> bytes:
        """One element of a hexadecimal string."""
        self._skip()
        if self.pos >= len(self.source):
            raise YaraSyntaxError("truncated hexadecimal string", self.line)
        ch = self.source[self.pos]
        if ch == "(":
            return self._alternative()
        if ch == "[":
            return self._jump()
        if ch == "~":
            return self._not()
        if ch == "?":
            return self._wildcard()
        # A digit followed by a question mark is the other half of the
        # nibble wildcard: the high nibble is known, the low one is not.
        if (self.source[self.pos + 1:self.pos + 2] == "?"
                and ch in "0123456789abcdefABCDEF"):
            high = int(ch, 16)
            self.pos += 2
            return self._class([(high << 4) | low for low in range(16)])
        return self._byte()

    # -- the entry point ----------------------------------------------------
    def compile(self) -> bytes:
        out = bytearray()
        while not self._eof():
            out.extend(self._item())
        return bytes(out)


def _compile_hex(source: str, line: int) -> bytes:
    """Turn a hexadecimal string into a regular expression."""
    return _HexCompiler(source, line).compile()


def _modifier_flags(modifiers: frozenset[str]) -> dict[str, bool]:
    """Resolve the modifier set into YARA's flags.

    YARA's rule is not the obvious one: the ASCII form is only used
    when neither ``wide`` nor ``base64``/``base64wide`` was asked for.
    A string with ``wide`` alone therefore matches **only** the wide
    form; ``wide ascii`` matches both.
    """
    has_wide = "wide" in modifiers
    has_base64 = "base64" in modifiers
    has_base64wide = "base64wide" in modifiers
    has_ascii = "ascii" in modifiers
    if not has_wide and not has_base64 and not has_base64wide:
        has_ascii = True
    return {
        "ascii": has_ascii,
        "wide": has_wide,
        "base64": has_base64,
        "base64wide": has_base64wide,
    }


def _check_modifier_combination(modifiers: frozenset[str], line: int) -> None:
    """Reject the modifier combinations that YARA itself rejects."""
    if "xor" in modifiers and "nocase" in modifiers:
        raise YaraSyntaxError("invalid modifier combination: xor nocase", line)
    if "base64" in modifiers and "nocase" in modifiers:
        raise YaraSyntaxError("invalid modifier combination: base64 nocase", line)
    if "base64wide" in modifiers and "nocase" in modifiers:
        raise YaraSyntaxError(
            "invalid modifier combination: base64wide nocase", line)
    if "base64" in modifiers and "fullword" in modifiers:
        raise YaraSyntaxError(
            "invalid modifier combination: base64 fullword", line)
    if "base64wide" in modifiers and "fullword" in modifiers:
        raise YaraSyntaxError(
            "invalid modifier combination: base64wide fullword", line)
    if "xor" in modifiers and "base64" in modifiers:
        raise YaraSyntaxError("invalid modifier combination: base64 xor", line)
    if "xor" in modifiers and "base64wide" in modifiers:
        raise YaraSyntaxError(
            "invalid modifier combination: base64wide xor", line)


def _compile_string(string: YaraString) -> None:
    """Compile the string into a regular expression over bytes."""
    modifiers = string.modifiers
    _check_modifier_combination(modifiers, string.line)
    flags = _modifier_flags(modifiers)
    if string.kind == "text":
        base = _unescape_text(string.source)
        variants: list[bytes] = []
        if flags["base64"] or flags["base64wide"]:
            # The base64 modifiers replace the plain form entirely: the
            # string is searched for in its encoded shape only.
            alphabet = string.value if isinstance(string.value, bytes) \
                else BASE64_ALPHABET
            sources: list[bytes] = []
            if flags["wide"]:
                sources.append(_widen(base))
            if flags["ascii"] or not flags["wide"]:
                sources.append(base)
            for source in sources:
                if flags["base64"]:
                    variants.extend(_base64_variants(source, alphabet))
                if flags["base64wide"]:
                    variants.extend(_widen(item)
                                   for item in _base64_variants(source, alphabet))
        else:
            if flags["wide"]:
                variants.append(_widen(base))
            if flags["ascii"]:
                variants.append(base)
        if "xor" in modifiers:
            # The XOR is applied after every other modifier, so a wide
            # string is XORed with its interleaved zeroes included.
            low, high = string.value if isinstance(string.value, tuple) \
                else (0, 255)
            xored: list[bytes] = []
            for variant in variants:
                xored.extend(_xor_variants(variant, low, high))
            variants = xored
        if not variants:
            variants = [base]
        regex_flags = re.IGNORECASE if "nocase" in modifiers else 0
        parts = []
        for variant in variants:
            escaped = re.escape(variant)
            if "fullword" in modifiers:
                escaped = _fullword_wrap(escaped)
            parts.append(escaped)
        pattern = b"|".join(parts)
    elif string.kind == "regex":
        source = string.source.encode("latin-1", "replace")
        regex_flags = 0
        if "nocase" in modifiers:
            regex_flags |= re.IGNORECASE
        if "i" in (string.value or ""):
            regex_flags |= re.IGNORECASE
        if "s" in (string.value or ""):
            regex_flags |= re.DOTALL
        variants = []
        if flags["wide"]:
            variants.append(_widen_regex_source(source))
        if flags["ascii"]:
            variants.append(source)
        parts = []
        for variant in variants:
            if "fullword" in modifiers:
                variant = _fullword_wrap(variant)
            parts.append(variant)
        pattern = b"|".join(parts)
    else:  # hex
        pattern = _compile_hex(string.source, string.line)
        regex_flags = re.IGNORECASE if "nocase" in modifiers else 0
    try:
        string.pattern = re.compile(pattern, regex_flags)
    except re.error as exc:
        raise YaraSyntaxError(
            f"cannot compile the string {string.identifier}: {exc}",
            string.line) from exc


# --------------------------------------------------------------------------
# the parser
# --------------------------------------------------------------------------
_STRING_MODIFIERS = {
    "nocase", "wide", "ascii", "fullword", "xor", "base64", "base64wide",
    "private",
}

_KEYWORDS = {
    "all", "and", "any", "ascii", "at", "base64", "base64wide", "condition",
    "contains", "defined", "endswith", "entrypoint", "false", "filesize",
    "for", "fullword", "global", "icontains", "iendswith", "iequals", "in",
    "int16", "int16be", "int32", "int32be", "int8", "int8be", "istartswith",
    "matches", "meta", "nocase", "none", "not", "of", "or", "private", "rule",
    "startswith", "strings", "them", "true", "uint16", "uint16be", "uint32",
    "uint32be", "uint8", "uint8be", "wide", "xor",
}

_COMPARISONS = {
    "==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge",
}

_STRING_OPERATORS = {
    "contains": "contains",
    "icontains": "icontains",
    "startswith": "startswith",
    "istartswith": "istartswith",
    "endswith": "endswith",
    "iendswith": "iendswith",
    "iequals": "iequals",
    "matches": "matches",
}


#: The modules this engine understands. A rule that imports something
#: else is rejected at load time: an unsupported module must be
#: visible, never silently match nothing.
SUPPORTED_MODULES = ("elf", "hash", "math")

#: The modules that exist in YARA but are not implemented here. They
#: are listed so that the error message can say what is missing.
KNOWN_UNSUPPORTED_MODULES = (
    "pe", "cuckoo", "magic", "dotnet", "time", "console", "string",
    "dex", "macho", "elfutils", "tests", "vt", "lnk", "opencl",
    "hash", "math",
)


class Parser:
    """The recursive descent parser of the YARA language."""

    def __init__(self, source: str, *, include_dir: Path | None = None,
                 depth: int = 0) -> None:
        self.source = source
        self.tokens = tokenize(source)
        self.pos = 0
        self.rules: list[YaraRule] = []
        self.imports: set[str] = set()
        self.include_dir = include_dir
        self.depth = depth

    # -- the token helpers --------------------------------------------------
    @property
    def current(self) -> Token:
        return self.tokens[self.pos]

    def peek(self, offset: int = 0) -> Token:
        index = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[index]

    def advance(self) -> Token:
        token = self.tokens[self.pos]
        if token.kind != "eof":
            self.pos += 1
        return token

    def accept(self, kind: str, value: Any = None) -> Token | None:
        token = self.current
        if token.kind != kind:
            return None
        if value is not None and token.value != value:
            return None
        return self.advance()

    def expect(self, kind: str, value: Any = None) -> Token:
        token = self.accept(kind, value)
        if token is None:
            wanted = value if value is not None else kind
            raise YaraSyntaxError(
                f"expected {wanted!r}, found {self.current.value!r}",
                self.current.line)
        return token

    def at_keyword(self, *words: str) -> bool:
        token = self.current
        return token.kind == "ident" and token.value in words

    def skip_newlines(self) -> None:
        """Skip the line breaks, which separate the section entries."""
        while self.current.kind == "newline":
            self.advance()

    # -- the rules ----------------------------------------------------------
    def parse(self) -> list[YaraRule]:
        while self.current.kind != "eof":
            self.skip_newlines()
            if self.current.kind == "eof":
                break
            if self.at_keyword("import"):
                self.parse_import()
                continue
            if self.at_keyword("include"):
                self.parse_include()
                continue
            self.parse_rule()
        return self.rules

    def parse_import(self) -> None:
        """``import "elf"`` - the module has to be one we implement."""
        token = self.advance()
        name = self.expect("text")
        module = _unescape_text(str(name.value)).decode("utf-8", "replace")
        if module not in SUPPORTED_MODULES:
            if module in KNOWN_UNSUPPORTED_MODULES:
                raise YaraSyntaxError(
                    f"the {module!r} module is not supported by AetherPulse",
                    token.line)
            raise YaraSyntaxError(f"unknown module {module!r}", token.line)
        self.imports.add(module)

    def parse_include(self) -> None:
        """``include "other.yar"`` - pull in another rule file."""
        token = self.advance()
        name = self.expect("text")
        filename = _unescape_text(str(name.value)).decode("utf-8", "replace")
        if self.depth >= 8:
            raise YaraSyntaxError("too many levels of included rules",
                                  token.line)
        if self.include_dir is None:
            raise YaraSyntaxError(
                "include is not allowed without a rule directory", token.line)
        path = self.include_dir / filename
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise YaraSyntaxError(
                f"cannot include {filename!r}: {exc}", token.line) from exc
        included = Parser(source, include_dir=self.include_dir,
                          depth=self.depth + 1)
        self.rules.extend(included.parse())
        self.imports.update(included.imports)

    def parse_rule(self) -> YaraRule:
        self.skip_newlines()
        global_rule = False
        private_rule = False
        while self.at_keyword("global", "private"):
            if self.current.value == "global":
                global_rule = True
            else:
                private_rule = True
            self.advance()
        self.expect("ident", "rule")
        name_token = self.expect("ident")
        name = str(name_token.value)
        tags: list[str] = []
        if self.accept("punct", ":"):
            # The tags are separated by spaces; a comma is tolerated.
            while True:
                if self.current.kind != "ident":
                    break
                tags.append(str(self.advance().value))
                self.accept("punct", ",")
                self.skip_newlines()
        self.skip_newlines()
        self.expect("punct", "{")
        rule = YaraRule(name=name, tags=tuple(tags), global_rule=global_rule,
                        private_rule=private_rule, line=name_token.line)
        self.parse_sections(rule)
        self.expect("punct", "}")
        self.rules.append(rule)
        return rule

    def parse_sections(self, rule: YaraRule) -> None:
        seen_meta = False
        seen_strings = False
        seen_condition = False
        while True:
            self.skip_newlines()
            # The closing brace is left for the caller: it owns the
            # body of the rule.
            if self.current.kind == "punct" and self.current.value == "}":
                break
            if self.at_keyword("meta"):
                if seen_meta:
                    raise YaraSyntaxError("duplicate meta section", rule.line)
                seen_meta = True
                self.advance()
                self.expect("punct", ":")
                self.parse_meta(rule)
                continue
            if self.at_keyword("strings"):
                if seen_strings:
                    raise YaraSyntaxError("duplicate strings section", rule.line)
                seen_strings = True
                self.advance()
                self.expect("punct", ":")
                self.parse_strings(rule)
                continue
            if self.at_keyword("condition"):
                if seen_condition:
                    raise YaraSyntaxError("duplicate condition section", rule.line)
                seen_condition = True
                self.advance()
                self.expect("punct", ":")
                rule.condition = self.parse_expression()
                continue
            raise YaraSyntaxError(
                f"unexpected {self.current.value!r} in the rule {rule.name}",
                self.current.line)
        if not seen_condition:
            raise YaraSyntaxError(
                f"the rule {rule.name} has no condition section", rule.line)

    def parse_meta(self, rule: YaraRule) -> None:
        self.skip_newlines()
        while self.current.kind == "ident" and not self.at_keyword(
                "meta", "strings", "condition"):
            key = str(self.advance().value)
            value: Any = True
            if self.accept("punct", "="):
                token = self.current
                if token.kind == "text":
                    value = _unescape_text(str(token.value)).decode(
                        "utf-8", "replace")
                    self.advance()
                elif token.kind == "number":
                    value = token.value
                    self.advance()
                elif token.kind == "ident":
                    value = str(token.value)
                    self.advance()
                elif token.kind == "punct" and token.value == "-":
                    self.advance()
                    number = self.expect("number")
                    value = -number.value
                else:
                    raise YaraSyntaxError(
                        f"bad metadata value for {key!r}", token.line)
            rule.meta[key] = value
            self.accept("punct", ",")
            self.skip_newlines()

    def parse_strings(self, rule: YaraRule) -> None:
        self.skip_newlines()
        while self.current.kind == "stringid":
            identifier_token = self.advance()
            identifier = str(identifier_token.value)
            self.expect("punct", "=")
            token = self.current
            if token.kind == "text":
                self.advance()
                string = YaraString(identifier=identifier, kind="text",
                                    source=str(token.value),
                                    line=token.line)
                self.parse_modifiers(string)
            elif token.kind == "hex":
                self.advance()
                string = YaraString(identifier=identifier, kind="hex",
                                    source=str(token.value), line=token.line)
            elif token.kind == "regex":
                self.advance()
                source = str(token.value)
                flags = ""
                while self.current.kind == "ident" and self.current.value in ("i", "s"):
                    flags += str(self.advance().value)
                string = YaraString(identifier=identifier, kind="regex",
                                    source=source, value=flags, line=token.line)
                self.parse_modifiers(string)
            else:
                raise YaraSyntaxError(
                    f"bad string definition for {identifier}", token.line)
            rule.strings.append(string)
            self.accept("punct", ",")
            self.skip_newlines()

    def parse_modifiers(self, string: YaraString) -> None:
        modifiers: set[str] = set()
        xor_range: tuple[int, int] | None = None
        alphabet: bytes | None = None
        while self.current.kind == "ident" and self.current.value in _STRING_MODIFIERS:
            word = str(self.advance().value)
            if word == "private":
                string.private = True
                continue
            if word in modifiers:
                raise YaraSyntaxError(
                    f"duplicated modifier {word!r}", string.line)
            if word == "xor":
                if self.accept("punct", "("):
                    low_token = self.expect("number")
                    low = int(low_token.value)
                    high = low
                    if self.accept("punct", "-"):
                        high = int(self.expect("number").value)
                    self.expect("punct", ")")
                    if low > high or low < 0 or high > 255:
                        raise YaraSyntaxError(
                            f"bad xor range ({low}-{high})", string.line)
                    xor_range = (low, high)
                modifiers.add(word)
                continue
            if word in ("base64", "base64wide"):
                if self.accept("punct", "("):
                    alphabet_token = self.expect("text")
                    self.expect("punct", ")")
                    alphabet = _unescape_text(str(alphabet_token.value))
                    if len(alphabet) != 64:
                        raise YaraSyntaxError(
                            "the length of the base64 alphabet must be 64",
                            string.line)
            modifiers.add(word)
        string.modifiers = frozenset(modifiers)
        if xor_range is not None:
            string.value = xor_range
        elif alphabet is not None:
            string.value = alphabet

    # -- the condition ------------------------------------------------------
    def parse_expression(self) -> Node:
        self.skip_newlines()
        return self.parse_or()

    def parse_or(self) -> Node:
        self.skip_newlines()
        node = self.parse_and()
        while True:
            self.skip_newlines()
            if not self.at_keyword("or"):
                break
            line = self.advance().line
            right = self.parse_and()
            node = Node("or", (node, right), line=line)
        return node

    def parse_and(self) -> Node:
        self.skip_newlines()
        node = self.parse_not()
        while True:
            self.skip_newlines()
            if not self.at_keyword("and"):
                break
            line = self.advance().line
            right = self.parse_not()
            node = Node("and", (node, right), line=line)
        return node

    def parse_not(self) -> Node:
        self.skip_newlines()
        if self.at_keyword("not"):
            line = self.advance().line
            return Node("not", (self.parse_not(),), line=line)
        return self.parse_comparison()

    def parse_comparison(self) -> Node:
        self.skip_newlines()
        node = self.parse_relational()
        self.skip_newlines()
        token = self.current
        if token.kind == "punct" and token.value in _COMPARISONS:
            self.advance()
            right = self.parse_relational()
            return Node(_COMPARISONS[token.value], (node, right), line=token.line)
        if token.kind == "ident" and token.value in _STRING_OPERATORS:
            self.advance()
            right = self.parse_relational()
            return Node(_STRING_OPERATORS[token.value], (node, right),
                        line=token.line)
        return node

    def parse_relational(self) -> Node:
        self.skip_newlines()
        node = self.parse_bitor()
        while True:
            self.skip_newlines()
            token = self.current
            if token.kind == "punct" and token.value in ("<", "<=", ">", ">="):
                self.advance()
                right = self.parse_bitor()
                node = Node({"<": "lt", "<=": "le", ">": "gt", ">=": "ge"}[
                    token.value], (node, right), line=token.line)
                continue
            if token.kind == "ident" and token.value == "at":
                self.advance()
                right = self.parse_bitor()
                node = Node("at", (node, right), line=token.line)
                continue
            if token.kind == "ident" and token.value == "in":
                self.advance()
                self.expect("punct", "(")
                low = self.parse_bitor()
                self.expect("punct", "..")
                high = self.parse_bitor()
                self.expect("punct", ")")
                node = Node("in", (node, low, high), line=token.line)
                continue
            return node

    def parse_bitor(self) -> Node:
        self.skip_newlines()
        node = self.parse_bitxor()
        while True:
            self.skip_newlines()
            if not (self.current.kind == "punct" and self.current.value == "|"):
                break
            line = self.advance().line
            node = Node("bitor", (node, self.parse_bitxor()), line=line)
        return node

    def parse_bitxor(self) -> Node:
        self.skip_newlines()
        node = self.parse_bitand()
        while True:
            self.skip_newlines()
            if not (self.current.kind == "punct" and self.current.value == "^"):
                break
            line = self.advance().line
            node = Node("bitxor", (node, self.parse_bitand()), line=line)
        return node

    def parse_bitand(self) -> Node:
        self.skip_newlines()
        node = self.parse_shift()
        while True:
            self.skip_newlines()
            if not (self.current.kind == "punct" and self.current.value == "&"):
                break
            line = self.advance().line
            node = Node("bitand", (node, self.parse_shift()), line=line)
        return node

    def parse_shift(self) -> Node:
        self.skip_newlines()
        node = self.parse_additive()
        while True:
            self.skip_newlines()
            if not (self.current.kind == "punct"
                    and self.current.value in ("<<", ">>")):
                break
            token = self.advance()
            kind = "shl" if token.value == "<<" else "shr"
            node = Node(kind, (node, self.parse_additive()), line=token.line)
        return node

    def parse_additive(self) -> Node:
        self.skip_newlines()
        node = self.parse_multiplicative()
        while True:
            self.skip_newlines()
            if not (self.current.kind == "punct"
                    and self.current.value in ("+", "-")):
                break
            token = self.advance()
            kind = "add" if token.value == "+" else "sub"
            node = Node(kind, (node, self.parse_multiplicative()),
                        line=token.line)
        return node

    def parse_multiplicative(self) -> Node:
        self.skip_newlines()
        node = self.parse_unary()
        while True:
            self.skip_newlines()
            if not (self.current.kind == "punct"
                    and self.current.value in ("*", "/", "\\", "%")):
                break
            token = self.advance()
            kind = {"*": "mul", "/": "div", "\\": "div", "%": "mod"}[token.value]
            node = Node(kind, (node, self.parse_unary()), line=token.line)
        return node

    def parse_unary(self) -> Node:
        self.skip_newlines()
        token = self.current
        if token.kind == "punct" and token.value == "-":
            self.advance()
            return Node("neg", (self.parse_unary(),), line=token.line)
        if token.kind == "punct" and token.value == "~":
            self.advance()
            return Node("bnot", (self.parse_unary(),), line=token.line)
        return self.parse_postfix()

    def parse_postfix(self) -> Node:
        node = self.parse_primary()
        while True:
            self.skip_newlines()
            token = self.current
            if token.kind == "punct" and token.value == "[":
                self.advance()
                index = self.parse_expression()
                self.expect("punct", "]")
                node = Node("index", (node, index), line=token.line)
                continue
            if token.kind == "punct" and token.value == ".":
                self.advance()
                member = self.expect("ident")
                name = str(member.value)
                # A module function call: hash.md5(...), math.entropy(...)
                if (self.current.kind == "punct"
                        and self.current.value == "("
                        and node.kind == "ruleref"):
                    self.advance()
                    arguments = self.parse_arguments()
                    node = Node("call", (tuple(arguments),),
                                value=f"{node.value}.{name}", line=token.line)
                    continue
                node = Node("member", (node, name), line=token.line)
                continue
            if token.kind == "ident" and token.value == "of":
                self.advance()
                node = self.parse_of(node)
                continue
            return node

    def parse_arguments(self) -> list[Node]:
        """The argument list of a call, without the parentheses."""
        arguments: list[Node] = []
        if not (self.current.kind == "punct" and self.current.value == ")"):
            while True:
                arguments.append(self.parse_expression())
                if not self.accept("punct", ","):
                    break
        self.expect("punct", ")")
        return arguments

    def parse_string_set(self) -> Node:
        """The ``( $a, $b* )`` set of a ``of`` expression."""
        self.expect("punct", "(")
        items: list[Node] = []
        while True:
            token = self.expect("stringid")
            name = str(token.value)
            wildcard = False
            # A trailing star makes the entry a wildcard: it matches
            # every string whose name starts with the prefix.
            if self.current.kind == "punct" and self.current.value == "*":
                self.advance()
                wildcard = True
            items.append(Node("setitem", (name, wildcard), line=token.line))
            if not self.accept("punct", ","):
                break
        self.expect("punct", ")")
        return Node("set", tuple(items))

    def parse_of(self, count: Node) -> Node:
        """The ``N of (...)`` operator."""
        if self.at_keyword("them"):
            self.advance()
            return Node("of", (count, Node("them")), line=count.line)
        return Node("of", (count, self.parse_string_set()), line=count.line)

    def parse_primary(self) -> Node:
        self.skip_newlines()
        token = self.current
        line = token.line
        if token.kind == "punct" and token.value == "(":
            self.advance()
            node = self.parse_expression()
            self.expect("punct", ")")
            return node
        if token.kind == "number":
            self.advance()
            # A literal may be a float: the comparison against the
            # entropy of a buffer needs the fraction.
            return Node("int", value=token.value, line=line)
        if token.kind == "text":
            self.advance()
            return Node("str", value=_unescape_text(str(token.value)), line=line)
        if token.kind == "regex":
            # A regular expression used as an operand of "matches".
            self.advance()
            return Node("regexstr", value=str(token.value), line=line)
        if token.kind == "stringid":
            self.advance()
            if token.value == "$":
                return Node("strid", value="$", line=line)
            return Node("strid", value=str(token.value), line=line)
        if token.kind == "punct" and token.value == "#":
            self.advance()
            return Node("count", value=self.parse_string_reference(),
                        line=line)
        if token.kind == "punct" and token.value == "@":
            self.advance()
            index = self.parse_optional_index()
            return Node("offset", (index,), value=self.parse_string_reference(),
                        line=line)
        if token.kind == "punct" and token.value == "!":
            self.advance()
            index = self.parse_optional_index()
            return Node("length", (index,), value=self.parse_string_reference(),
                        line=line)
        if token.kind == "ident":
            word = str(token.value)
            if word == "true":
                self.advance()
                return Node("bool", value=True, line=line)
            if word == "false":
                self.advance()
                return Node("bool", value=False, line=line)
            if word == "filesize":
                self.advance()
                return Node("filesize", line=line)
            if word == "entrypoint":
                self.advance()
                return Node("entrypoint", line=line)
            if word == "defined":
                self.advance()
                return Node("defined", (self.parse_comparison(),), line=line)
            if word in ("uint8", "uint16", "uint32", "uint16be", "uint32be",
                        "int8", "int16", "int32", "int16be", "int32be"):
                self.advance()
                self.expect("punct", "(")
                argument = self.parse_expression()
                self.expect("punct", ")")
                return Node("func", (argument,), value=word, line=line)
            if word == "for":
                return self.parse_for()
            if word in ("any", "all", "none"):
                self.advance()
                self.expect("ident", "of")
                return self.parse_of(Node("int", value=word, line=line))
            self.advance()
            # A rule reference or a module.
            if self.current.kind == "punct" and self.current.value == "(":
                arguments = self.parse_arguments()
                return Node("call", (tuple(arguments),), value=word, line=line)
            return Node("ruleref", value=word, line=line)
        raise YaraSyntaxError(f"unexpected {token.value!r}", line)

    def parse_optional_index(self) -> Node | None:
        if self.current.kind == "punct" and self.current.value == "[":
            self.advance()
            index = self.parse_expression()
            self.expect("punct", "]")
            return index
        return None

    def parse_string_reference(self) -> str:
        """The name of the string a ``#``/``@``/``!`` operator refers to.

        YARA writes the name without the dollar sign - ``#a`` is the
        number of occurrences of ``$a`` - so the dollar is put back
        here. A lone ``$`` refers to the string of the enclosing
        ``for`` loop.
        """
        token = self.current
        if token.kind == "stringid":
            self.advance()
            return str(token.value)
        if token.kind == "ident":
            self.advance()
            return "$" + str(token.value)
        return "$"

    def parse_for(self) -> Node:
        """The ``for .. of .. : ( ... )`` operator."""
        self.skip_newlines()
        line = self.expect("ident", "for").line
        if self.at_keyword("any", "all", "none"):
            word = str(self.advance().value)
            count = Node("int", value=word, line=line)
        else:
            count = self.parse_expression()
        self.expect("ident", "of")
        if self.at_keyword("them"):
            self.advance()
            set_node = Node("them", line=line)
        else:
            set_node = self.parse_string_set()
        self.expect("punct", ":")
        self.expect("punct", "(")
        body = self.parse_expression()
        self.expect("punct", ")")
        return Node("forof", (count, set_node, body), line=line)


def parse_rules(source: str, *, include_dir: Path | None = None) -> list[YaraRule]:
    """Parse a YARA rule file into a list of rules."""
    rules = Parser(source, include_dir=include_dir).parse()
    for rule in rules:
        for string in rule.strings:
            _compile_string(string)
    _check_references(rules)
    return rules


def _check_references(rules: list[YaraRule]) -> None:
    """Every rule that is referenced must exist before it is used."""
    known: set[str] = set()
    for rule in rules:
        for node in _walk(rule.condition):
            if node.kind == "ruleref" and node.value not in known:
                if node.value in SUPPORTED_MODULES:
                    # A module used without importing it is still a
                    # module, not a rule.
                    continue
                raise YaraSyntaxError(
                    f"the rule {rule.name} refers to the unknown rule "
                    f"{node.value!r}", rule.line)
        known.add(rule.name)


def _walk(node: Node | None) -> Iterable[Node]:
    """Every node of a condition tree."""
    if node is None:
        return
    yield node
    for argument in node.args:
        if isinstance(argument, Node):
            yield from _walk(argument)
        elif isinstance(argument, tuple):
            for item in argument:
                if isinstance(item, Node):
                    yield from _walk(item)


# --------------------------------------------------------------------------
# the modules
# --------------------------------------------------------------------------
class _Undefined:
    """The value of an expression that has no result."""

    _instance: _Undefined | None = None

    def __new__(cls) -> _Undefined:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __bool__(self) -> bool:
        return False

    def __repr__(self) -> str:
        return "undefined"


UNDEFINED = _Undefined()


#: The ELF constants that YARA exposes as ``elf.ET_EXEC`` and friends.
ELF_TYPES = {
    "ET_NONE": 0, "ET_REL": 1, "ET_EXEC": 2, "ET_DYN": 3, "ET_CORE": 4,
}

ELF_MACHINES = {
    "EM_NONE": 0, "EM_M32": 1, "EM_SPARC": 2, "EM_386": 3, "EM_68K": 4,
    "EM_88K": 5, "EM_860": 7, "EM_MIPS": 8, "EM_MIPS_RS3_LE": 10,
    "EM_PPC": 20, "EM_PPC64": 21, "EM_ARM": 40, "EM_X86_64": 62,
    "EM_AARCH64": 183,
}


class ElfModule:
    """The ``elf`` module: the structure of an ELF file."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.valid = False
        self.type = 0
        self.machine = 0
        self.entry_point = 0
        self.sections: list[dict[str, Any]] = []
        self.segments: list[dict[str, Any]] = []
        self.number_of_sections = 0
        self.number_of_segments = 0
        self._parse()

    def _parse(self) -> None:
        data = self.data
        if len(data) < 64 or data[:4] != b"\x7fELF":
            return
        self.valid = True
        bits = data[4]
        endian = "<" if data[5] == 1 else ">"
        try:
            if bits == 1 or bits == 2:
                (self.type, self.machine, _version, self.entry_point,
                 _phoff, self.shoff, _flags, _ehsize, _phentsize,
                 self.number_of_segments, _shentsize,
                 self.number_of_sections, _shstrndx) = struct.unpack_from(
                    endian + "HHIQQQIHHHHHH", data, 16)
                self._parse_sections(endian, 64, self.shoff, self.shoff)
            else:
                return
        except (struct.error, IndexError):
            self.valid = False

    def _parse_sections(self, endian: str, header_size: int, offset: int,
                        table: int) -> None:
        data = self.data
        if not offset or offset >= len(data):
            return
        count = min(self.number_of_sections, 4096)
        raw: list[tuple[int, ...]] = []
        for index in range(count):
            start = offset + index * 64
            if start + 64 > len(data):
                break
            raw.append(struct.unpack_from(endian + "IIQQQQIIQQ", data, start))
        names = b""
        if raw:
            _name, sh_type, _flags, _addr, sh_off, sh_size, link, _info, \
                _align, sh_entsize = raw[-1] if self.number_of_sections <= len(raw) \
                else raw[0]
            for item in raw:
                if item[1] == 3:      # SHT_STRTAB
                    names = data[item[4]:item[4] + item[5]]
                    break
        for item in raw:
            name_offset, sh_type, sh_flags, sh_addr, sh_off, sh_size, \
                link, _info, sh_align, sh_entsize = item
            name = ""
            if names:
                end = names.find(b"\x00", name_offset)
                if end >= 0:
                    name = names[name_offset:end].decode("utf-8", "replace")
            self.sections.append({
                "name": name,
                "type": sh_type,
                "flags": sh_flags,
                "address": sh_addr,
                "offset": sh_off,
                "size": sh_size,
                "link": link,
                "alignment": sh_align,
                "entry_size": sh_entsize,
            })

    # -- the accessors ------------------------------------------------------
    def section_index(self, name: str) -> int:
        for index, section in enumerate(self.sections):
            if section["name"] == name:
                return index
        return UNDEFINED  # type: ignore[return-value]

    def get(self, name: str) -> Any:
        if name == "type":
            return self.type
        if name == "machine":
            return self.machine
        if name == "entry_point":
            return self.entry_point
        if name == "number_of_sections":
            return self.number_of_sections
        if name == "number_of_segments":
            return self.number_of_segments
        if name == "sections":
            return self.sections
        if name == "segments":
            return self.segments
        if name in ELF_TYPES:
            return ELF_TYPES[name]
        if name in ELF_MACHINES:
            return ELF_MACHINES[name]
        raise YaraError(f"the elf module has no member {name!r}")


class HashModule:
    """The ``hash`` module: the hashes of the scanned data."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def slice(self, offset: int = 0, length: int | None = None) -> bytes:
        start = max(0, int(offset))
        if length is None:
            return self.data[start:]
        return self.data[start:start + max(0, int(length))]

    def md5(self, offset: int = 0, length: int | None = None) -> str:
        return hashlib.md5(self.slice(offset, length)).hexdigest()

    def sha1(self, offset: int = 0, length: int | None = None) -> str:
        return hashlib.sha1(self.slice(offset, length)).hexdigest()

    def sha256(self, offset: int = 0, length: int | None = None) -> str:
        return hashlib.sha256(self.slice(offset, length)).hexdigest()

    def checksum32(self, offset: int = 0, length: int | None = None) -> int:
        import zlib
        return zlib.crc32(self.slice(offset, length)) & 0xFFFFFFFF


class MathModule:
    """The ``math`` module: the statistics of the scanned data."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def slice(self, offset: int = 0, length: int | None = None) -> bytes:
        start = max(0, int(offset))
        if length is None:
            return self.data[start:]
        return self.data[start:start + max(0, int(length))]

    def entropy(self, offset: int = 0, length: int | None = None) -> float:
        data = self.slice(offset, length)
        if not data:
            return 0.0
        counts = [0] * 256
        for byte in data:
            counts[byte] += 1
        total = len(data)
        result = 0.0
        for count in counts:
            if not count:
                continue
            probability = count / total
            result -= probability * math.log2(probability)
        return result

    def mean(self, offset: int = 0, length: int | None = None) -> float:
        data = self.slice(offset, length)
        if not data:
            return 0.0
        return sum(data) / len(data)

    def deviation(self, offset: int = 0, length: int | None = None) -> float:
        data = self.slice(offset, length)
        if not data:
            return 0.0
        average = self.mean(offset, length)
        return math.sqrt(sum((byte - average) ** 2 for byte in data) / len(data))


def build_modules(data: bytes) -> dict[str, Any]:
    """Build the module set for a buffer."""
    return {
        "elf": ElfModule(data),
        "hash": HashModule(data),
        "math": MathModule(data),
    }


# --------------------------------------------------------------------------
# the evaluator
# --------------------------------------------------------------------------
def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return value
    return None


def _to_number(value: Any) -> float | None:
    """A value as a number, when it is one."""
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _as_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


class ScanContext:
    """The state of one scan."""

    def __init__(self, data: bytes, *, path: str = "") -> None:
        self.data = data
        self.path = path
        self.filesize = len(data)
        self.modules = build_modules(data)
        self.matches: dict[str, list[tuple[int, int]]] = {}
        self.rule_results: dict[str, bool] = {}
        self.rule: YaraRule | None = None
        self.current_string: str | None = None


class Evaluator:
    """Evaluates a condition against a buffer."""

    def __init__(self, context: ScanContext) -> None:
        self.context = context

    # -- the entry point ----------------------------------------------------
    def evaluate(self, node: Node) -> Any:
        handler = getattr(self, f"_eval_{node.kind}", None)
        if handler is None:
            raise YaraError(f"cannot evaluate the expression {node.kind!r}")
        return handler(node)

    # -- the boolean operators ----------------------------------------------
    def _eval_bool(self, node: Node) -> bool:
        return bool(node.value)

    def _eval_and(self, node: Node) -> bool:
        return bool(self.evaluate(node.args[0])) and bool(self.evaluate(node.args[1]))

    def _eval_or(self, node: Node) -> bool:
        return bool(self.evaluate(node.args[0])) or bool(self.evaluate(node.args[1]))

    def _eval_not(self, node: Node) -> bool:
        return not bool(self.evaluate(node.args[0]))

    def _eval_defined(self, node: Node) -> bool:
        value = self.evaluate(node.args[0])
        return value is not UNDEFINED

    # -- the comparisons ----------------------------------------------------
    def _compare(self, node: Node, left: Any, right: Any) -> bool:
        left_number = _to_number(left)
        right_number = _to_number(right)
        if left_number is not None and right_number is not None:
            return left_number == right_number
        return _as_text(left) == _as_text(right)

    def _eval_eq(self, node: Node) -> bool:
        return self._compare(node, self.evaluate(node.args[0]),
                             self.evaluate(node.args[1]))

    def _eval_ne(self, node: Node) -> bool:
        return not self._compare(node, self.evaluate(node.args[0]),
                                 self.evaluate(node.args[1]))

    def _eval_lt(self, node: Node) -> bool:
        left = _to_number(self.evaluate(node.args[0]))
        right = _to_number(self.evaluate(node.args[1]))
        if left is None or right is None:
            return False
        return left < right

    def _eval_le(self, node: Node) -> bool:
        left = _to_number(self.evaluate(node.args[0]))
        right = _to_number(self.evaluate(node.args[1]))
        if left is None or right is None:
            return False
        return left <= right

    def _eval_gt(self, node: Node) -> bool:
        left = _to_number(self.evaluate(node.args[0]))
        right = _to_number(self.evaluate(node.args[1]))
        if left is None or right is None:
            return False
        return left > right

    def _eval_ge(self, node: Node) -> bool:
        left = _to_number(self.evaluate(node.args[0]))
        right = _to_number(self.evaluate(node.args[1]))
        if left is None or right is None:
            return False
        return left >= right

    # -- the arithmetic -----------------------------------------------------
    def _arith(self, node: Node, operation: Any) -> int:
        left = _to_int(self.evaluate(node.args[0]))
        right = _to_int(self.evaluate(node.args[1]))
        if left is None or right is None:
            return 0
        return operation(left, right)

    def _eval_add(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a + b)

    def _eval_sub(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a - b)

    def _eval_mul(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a * b)

    def _eval_div(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a // b if b else 0)

    def _eval_mod(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a % b if b else 0)

    def _eval_bitor(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a | b)

    def _eval_bitxor(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a ^ b)

    def _eval_bitand(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a & b)

    def _eval_shl(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a << (b & 63) if b >= 0 else 0)

    def _eval_shr(self, node: Node) -> int:
        return self._arith(node, lambda a, b: a >> (b & 63) if b >= 0 else 0)

    def _eval_neg(self, node: Node) -> int:
        value = _to_int(self.evaluate(node.args[0]))
        return -value if value is not None else 0

    def _eval_bnot(self, node: Node) -> int:
        value = _to_int(self.evaluate(node.args[0]))
        return ~value if value is not None else 0

    # -- the string operators -----------------------------------------------
    def _eval_contains(self, node: Node) -> bool:
        return _as_text(self.evaluate(node.args[1])) in \
            _as_text(self.evaluate(node.args[0]))

    def _eval_icontains(self, node: Node) -> bool:
        return _as_text(self.evaluate(node.args[1])).lower() in \
            _as_text(self.evaluate(node.args[0])).lower()

    def _eval_startswith(self, node: Node) -> bool:
        return _as_text(self.evaluate(node.args[0])).startswith(
            _as_text(self.evaluate(node.args[1])))

    def _eval_istartswith(self, node: Node) -> bool:
        return _as_text(self.evaluate(node.args[0])).lower().startswith(
            _as_text(self.evaluate(node.args[1])).lower())

    def _eval_endswith(self, node: Node) -> bool:
        return _as_text(self.evaluate(node.args[0])).endswith(
            _as_text(self.evaluate(node.args[1])))

    def _eval_iendswith(self, node: Node) -> bool:
        return _as_text(self.evaluate(node.args[0])).lower().endswith(
            _as_text(self.evaluate(node.args[1])).lower())

    def _eval_iequals(self, node: Node) -> bool:
        return _as_text(self.evaluate(node.args[0])).lower() == \
            _as_text(self.evaluate(node.args[1])).lower()

    def _eval_matches(self, node: Node) -> bool:
        pattern = self.evaluate(node.args[1])
        if not isinstance(pattern, bytes):
            pattern = _as_text(pattern).encode("utf-8", "replace")
        text = self.evaluate(node.args[0])
        if not isinstance(text, bytes):
            text = _as_text(text).encode("utf-8", "replace")
        try:
            return re.search(pattern, text) is not None
        except re.error:
            return False
    # -- the variables ------------------------------------------------------
    def _eval_int(self, node: Node) -> Any:
        # A literal may be a float: the comparison against the entropy
        # of a buffer needs the fraction.
        return node.value

    def _eval_str(self, node: Node) -> bytes:
        return node.value

    def _eval_regexstr(self, node: Node) -> bytes:
        return str(node.value).encode("latin-1", "replace")

    def _eval_filesize(self, node: Node) -> int:
        return self.context.filesize

    def _eval_entrypoint(self, node: Node) -> Any:
        elf = self.context.modules.get("elf")
        if elf is None or not elf.valid:
            return UNDEFINED
        return elf.entry_point

    def _eval_strid(self, node: Node) -> bool:
        identifier = node.value
        if identifier == "$":
            identifier = self.context.current_string or ""
        return bool(self.context.matches.get(identifier))

    def _eval_count(self, node: Node) -> int:
        identifier = node.value
        if identifier == "$":
            identifier = self.context.current_string or ""
        return len(self.context.matches.get(identifier, []))

    def _eval_offset(self, node: Node) -> Any:
        identifier = node.value
        if identifier == "$":
            identifier = self.context.current_string or ""
        matches = self.context.matches.get(identifier, [])
        if not matches:
            return UNDEFINED
        index_node = node.args[0] if node.args else None
        index = 1
        if index_node is not None:
            value = _to_int(self.evaluate(index_node))
            if value is None:
                return UNDEFINED
            index = value
        if index < 1 or index > len(matches):
            return UNDEFINED
        return matches[index - 1][0]

    def _eval_length(self, node: Node) -> Any:
        identifier = node.value
        if identifier == "$":
            identifier = self.context.current_string or ""
        matches = self.context.matches.get(identifier, [])
        if not matches:
            return UNDEFINED
        index_node = node.args[0] if node.args else None
        index = 1
        if index_node is not None:
            value = _to_int(self.evaluate(index_node))
            if value is None:
                return UNDEFINED
            index = value
        if index < 1 or index > len(matches):
            return UNDEFINED
        return matches[index - 1][1]

    def _string_identifier(self, node: Node) -> str | None:
        """The name of the string an operator refers to.

        The ``at`` and ``in`` operators work on the *identifier* of a
        string, not on its truth value: ``$a at 0`` asks whether the
        string ``$a`` was found at the offset zero.
        """
        if node.kind == "strid":
            identifier = str(node.value)
            if identifier == "$":
                return self.context.current_string
            return identifier
        return None

    def _eval_at(self, node: Node) -> bool:
        identifier = self._string_identifier(node.args[0])
        offset = _to_int(self.evaluate(node.args[1]))
        if offset is None or identifier is None:
            return False
        matches = self.context.matches.get(identifier, [])
        return any(position == offset for position, _ in matches)

    def _eval_in(self, node: Node) -> bool:
        identifier = self._string_identifier(node.args[0])
        low = _to_int(self.evaluate(node.args[1]))
        high = _to_int(self.evaluate(node.args[2]))
        if low is None or high is None or identifier is None:
            return False
        matches = self.context.matches.get(identifier, [])
        return any(low <= position <= high for position, _ in matches)

    # -- the sets -----------------------------------------------------------
    def _resolve_set(self, node: Node) -> list[str]:
        if node.kind == "them":
            rule = self.context.rule
            return list(rule.identifiers) if rule else []
        identifiers: list[str] = []
        rule = self.context.rule
        known = rule.identifiers if rule else []
        for item in node.args:
            pattern = str(item.args[0])
            if item.args[1]:
                prefix = pattern.rstrip("*")
                identifiers.extend(
                    name for name in known if name.startswith(prefix))
            else:
                identifiers.append(pattern)
        return identifiers

    def _eval_of(self, node: Node) -> bool:
        identifiers = self._resolve_set(node.args[1])
        if not identifiers:
            return False
        present = sum(1 for name in identifiers
                      if self.context.matches.get(name))
        wanted = node.args[0]
        if wanted.kind == "int" and isinstance(wanted.value, str):
            word = wanted.value
            if word == "any":
                return present >= 1
            if word == "all":
                return present == len(identifiers)
            if word == "none":
                return present == 0
        count = _to_int(self.evaluate(wanted))
        if count is None:
            return False
        if count == 0:
            return present == 0
        return present >= count

    def _eval_forof(self, node: Node) -> bool:
        identifiers = self._resolve_set(node.args[1])
        body = node.args[2]
        wanted = node.args[0]
        previous = self.context.current_string
        satisfied = 0
        try:
            for identifier in identifiers:
                self.context.current_string = identifier
                if bool(self.evaluate(body)):
                    satisfied += 1
        finally:
            self.context.current_string = previous
        if wanted.kind == "int" and isinstance(wanted.value, str):
            word = wanted.value
            if word == "any":
                return satisfied >= 1
            if word == "all":
                return satisfied == len(identifiers)
            if word == "none":
                return satisfied == 0
        count = _to_int(self.evaluate(wanted))
        if count is None:
            return False
        return satisfied >= count

    # -- the modules --------------------------------------------------------
    def _eval_member(self, node: Node) -> Any:
        target = node.args[0]
        name = str(node.args[1])
        if target.kind == "ruleref":
            module = self.context.modules.get(target.value)
            if module is None:
                return UNDEFINED
            try:
                return module.get(name)
            except YaraError:
                return UNDEFINED
        value = self.evaluate(target)
        if isinstance(value, dict):
            return value.get(name, UNDEFINED)
        if isinstance(value, list):
            # A field of every element of an array - YARA's way of
            # asking "does any section have this name?".
            results = [item.get(name, UNDEFINED) for item in value
                       if isinstance(item, dict)]
            if not results:
                return UNDEFINED
            return results[0] if len(results) == 1 else results
        return UNDEFINED

    def _eval_index(self, node: Node) -> Any:
        target = self.evaluate(node.args[0])
        index = _to_int(self.evaluate(node.args[1]))
        if index is None:
            return UNDEFINED
        if isinstance(target, list):
            if index < 0 or index >= len(target):
                return UNDEFINED
            return target[index]
        if isinstance(target, bytes):
            if index < 0 or index >= len(target):
                return UNDEFINED
            return target[index:index + 1]
        return UNDEFINED

    def _eval_call(self, node: Node) -> Any:
        name = str(node.value)
        arguments = node.args[0]
        # The name is either "module.function" or a bare function of
        # the module named in the first argument.
        if "." in name:
            module_name, _, function_name = name.partition(".")
        else:
            module_name, function_name = name, name
        module = self.context.modules.get(module_name)
        if module is None:
            return UNDEFINED
        method = getattr(module, function_name, None)
        if method is None or not callable(method):
            return UNDEFINED
        values = []
        for argument in arguments:
            value = self.evaluate(argument)
            number = _to_int(value)
            values.append(number if number is not None else value)
        try:
            return method(*values)
        except (TypeError, ValueError, IndexError):
            return UNDEFINED

    def _eval_func(self, node: Node) -> Any:
        name = str(node.value)
        offset = _to_int(self.evaluate(node.args[0]))
        if offset is None:
            return UNDEFINED
        data = self.context.data
        if offset < 0 or offset >= len(data):
            return UNDEFINED
        sizes = {"8": 1, "16": 2, "32": 4}
        core = name
        if core.startswith("uint"):
            core = core[4:]
        elif core.startswith("int"):
            core = core[3:]
        signed = name.startswith("int")
        big_endian = core.endswith("be")
        if big_endian:
            core = core[:-2]
        size = sizes.get(core)
        if size is None:
            return UNDEFINED
        chunk = data[offset:offset + size]
        if len(chunk) < size:
            return UNDEFINED
        value = int.from_bytes(chunk, "big" if big_endian else "little")
        if signed and value & (1 << (size * 8 - 1)):
            value -= 1 << (size * 8)
        return value

    def _eval_ruleref(self, node: Node) -> bool:
        name = str(node.value)
        if name in self.context.modules:
            return False
        return bool(self.context.rule_results.get(name, False))


# --------------------------------------------------------------------------
# the scanner
# --------------------------------------------------------------------------
class YaraScanner:
    """Matches a set of YARA rules against a buffer."""

    def __init__(self, rules: Sequence[YaraRule]) -> None:
        self.rules = list(rules)
        self.by_name = {rule.name: rule for rule in self.rules}
        self.global_rules = [rule for rule in self.rules if rule.global_rule]

    @classmethod
    def from_source(cls, source: str) -> YaraScanner:
        return cls(parse_rules(source))

    @classmethod
    def from_file(cls, path: Path | str) -> YaraScanner:
        return cls(load_rules_file(Path(path)))

    def scan(self, data: bytes, *, path: str = "") -> list[YaraMatch]:
        """Every rule that matches the buffer."""
        context = ScanContext(data, path=path)
        evaluator = Evaluator(context)
        matches: list[YaraMatch] = []
        for rule in self.global_rules:
            if not self._evaluate_rule(rule, context, evaluator):
                return []
        for rule in self.rules:
            if rule.global_rule or rule.private_rule:
                continue
            if not self._evaluate_rule(rule, context, evaluator):
                continue
            matches.append(YaraMatch(
                rule=rule.name,
                tags=rule.tags,
                meta=dict(rule.meta),
                strings={string.identifier: list(context.matches.get(
                    string.identifier, []))
                    for string in rule.strings
                    if not string.private and context.matches.get(
                        string.identifier)},
            ))
        return matches

    def _evaluate_rule(self, rule: YaraRule, context: ScanContext,
                       evaluator: Evaluator) -> bool:
        context.rule = rule
        context.matches = {}
        for string in rule.strings:
            context.matches[string.identifier] = string.scan(context.data)
        try:
            result = bool(evaluator.evaluate(rule.condition))
        except YaraError:
            result = False
        context.rule_results[rule.name] = result
        return result


def load_rules_file(path: Path) -> list[YaraRule]:
    """Load the rules of one file.

    The directory of the file is the one an ``include`` looks into, so
    that a set of rule files can be shipped together.
    """
    source = path.read_text(encoding="utf-8", errors="replace")
    rules = parse_rules(source, include_dir=path.parent)
    for rule in rules:
        rule.meta.setdefault("source", str(path))
    return rules


def load_rules_dir(path: Path) -> list[YaraRule]:
    """Load every rule file of a directory."""
    rules: list[YaraRule] = []
    for entry in sorted(path.glob("*.yar")):
        rules.extend(load_rules_file(entry))
    for entry in sorted(path.glob("*.yara")):
        rules.extend(load_rules_file(entry))
    return rules
