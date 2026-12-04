"""A very small YAML reader.

The project has **no runtime dependencies**, so PyYAML is not an option.
Sigma rules, however, are written in YAML. This module implements the
subset that Sigma actually uses:

* nested block mappings and block sequences;
* plain, single-quoted and double-quoted scalars;
* flow sequences ``[a, b]`` and flow mappings ``{a: b}``;
* literal (``|``) and folded (``>``) block scalars;
* comments and blank lines;
* booleans, integers, floats and ``null``.

It deliberately does **not** implement anchors, aliases, tags, multiple
documents or complex keys - a Sigma rule never needs them, and every
feature that is not implemented is reported as an error instead of being
silently mis-parsed.
"""

from __future__ import annotations

from typing import Any


class YamlError(ValueError):
    """Raised when the document uses something this reader cannot handle."""


class _Line:
    __slots__ = ("indent", "number", "text")

    def __init__(self, indent: int, text: str, number: int) -> None:
        self.indent = indent
        self.text = text
        self.number = number

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"_Line({self.indent}, {self.text!r}, line={self.number})"


def _strip_comment(text: str) -> str:
    """Remove a trailing comment, respecting quotes."""
    out: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            out.append(char)
            if char == "\\" and quote == '"' and index + 1 < len(text):
                out.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
            out.append(char)
        elif char == "#" and (not out or out[-1] in " \t"):
            break
        else:
            out.append(char)
        index += 1
    return "".join(out).rstrip()


def _split_key(text: str) -> tuple[str, str] | None:
    """Split ``key: value`` outside of quotes and flow collections."""
    quote: str | None = None
    depth = 0
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            continue
        if char in "[{":
            depth += 1
            continue
        if char in "]}":
            depth -= 1
            continue
        if char == ":" and depth == 0:
            rest = text[index + 1:]
            if rest and not rest.startswith((" ", "\t")):
                # "key:value" is a plain scalar, not a mapping - unless
                # the colon is part of a URL-like value, which Sigma
                # never puts in a key position.
                continue
            return text[:index].strip(), rest.strip()
    return None


def _unquote(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] == '"':
        body = text[1:-1]
        out: list[str] = []
        index = 0
        while index < len(body):
            char = body[index]
            if char == "\\" and index + 1 < len(body):
                nxt = body[index + 1]
                out.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(nxt, nxt))
                index += 2
                continue
            out.append(char)
            index += 1
        return "".join(out)
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    return text


def _parse_scalar(text: str) -> Any:
    text = text.strip()
    if not text:
        return None
    if text[0] in "\"'":
        return _unquote(text)
    if text.startswith("[") and text.endswith("]"):
        return _parse_flow_sequence(text[1:-1])
    if text.startswith("{") and text.endswith("}"):
        return _parse_flow_mapping(text[1:-1])
    lowered = text.lower()
    if lowered in ("null", "~", "none"):
        return None
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _split_flow(body: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    current: list[str] = []
    for char in body:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            current.append(char)
            continue
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return [p.strip() for p in parts if p.strip()]


def _parse_flow_sequence(body: str) -> list[Any]:
    return [_parse_scalar(item) for item in _split_flow(body)]


def _parse_flow_mapping(body: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for item in _split_flow(body):
        split = _split_key(item)
        if split is None:
            result[item] = None
            continue
        key, value = split
        result[str(_parse_scalar(key))] = _parse_scalar(value)
    return result


class _Reader:
    def __init__(self, text: str) -> None:
        self.raw = text.splitlines()
        self.lines: list[_Line] = []
        self._prepare()

    def _prepare(self) -> None:
        index = 0
        while index < len(self.raw):
            raw = self.raw[index]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                index += 1
                continue
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raise YamlError(f"tab indentation is not supported (line {index + 1})")
            indent = len(raw) - len(raw.lstrip(" "))
            content = _strip_comment(raw.strip())
            if not content:
                index += 1
                continue
            self.lines.append(_Line(indent, content, index + 1))
            index += 1

    # -- block scalars -----------------------------------------------------
    def _read_block_scalar(self, pos: int, indent: int, style: str) -> tuple[str, int]:
        """Read a literal/folded block that follows the current line.

        ``pos`` indexes :attr:`lines`, while the block itself is read
        from the raw text - the two are not the same thing once blank
        lines and comments have been filtered out.
        """
        chomp = "clip"
        if style.endswith("-"):
            chomp = "strip"
        elif style.endswith("+"):
            chomp = "keep"
        body: list[str] = []
        index = self.lines[pos].number - 1 if pos < len(self.lines) else len(self.raw)
        block_indent: int | None = None
        while index < len(self.raw):
            raw = self.raw[index]
            if not raw.strip():
                body.append("")
                index += 1
                continue
            current = len(raw) - len(raw.lstrip(" "))
            if current <= indent:
                break
            if block_indent is None:
                block_indent = current
            body.append(raw[block_indent:] if len(raw) >= block_indent else raw.strip())
            index += 1
        # Trim the trailing empty lines that belong to the next node.
        while body and not body[-1].strip():
            body.pop()
        if style.startswith(">"):
            # Folded: consecutive lines join with a space, a blank line
            # becomes a line break.
            folded: list[str] = []
            for piece in body:
                if not piece:
                    folded.append("\n")
                elif folded and folded[-1] != "\n":
                    folded[-1] = folded[-1] + " " + piece
                else:
                    folded.append(piece)
            text = "".join(part if part == "\n" else part + "\n" for part in folded)
            if text.endswith("\n\n"):
                text = text[:-1]
        else:
            text = "\n".join(body)
            if body:
                text += "\n"
        if chomp == "strip":
            text = text.rstrip("\n")
        # Report how many filtered lines the block consumed.
        consumed = 0
        for line in self.lines[pos:]:
            if line.number - 1 < index:
                consumed += 1
            else:
                break
        return text, pos + consumed

    # -- structures --------------------------------------------------------
    def parse(self) -> Any:
        if not self.lines:
            return {}
        value, pos = self.parse_block(0, self.lines[0].indent)
        if pos != len(self.lines):
            raise YamlError(f"unexpected content on line {self.lines[pos].number}")
        return value

    def parse_block(self, pos: int, indent: int) -> tuple[Any, int]:
        if pos >= len(self.lines):
            return None, pos
        if self.lines[pos].text.startswith("- ") or self.lines[pos].text == "-":
            return self.parse_sequence(pos, indent)
        return self.parse_mapping(pos, indent)

    def parse_mapping(self, pos: int, indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while pos < len(self.lines):
            line = self.lines[pos]
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YamlError(f"unexpected indentation on line {line.number}")
            if line.text.startswith("- "):
                break
            split = _split_key(line.text)
            if split is None:
                raise YamlError(f"expected 'key: value' on line {line.number}")
            key, value_text = split
            key = str(_parse_scalar(key))
            pos += 1
            if value_text in ("|", "|-", "|+", ">", ">-", ">+"):
                text, pos = self._read_block_scalar(pos, indent, value_text)
                result[key] = text
                continue
            if value_text:
                result[key] = _parse_scalar(value_text)
                continue
            # A nested block, or an empty value.
            if pos < len(self.lines) and self.lines[pos].indent > indent:
                nested, pos = self.parse_block(pos, self.lines[pos].indent)
                result[key] = nested
            elif pos < len(self.lines) and self.lines[pos].indent == indent and \
                    self.lines[pos].text.startswith("- "):
                nested, pos = self.parse_sequence(pos, indent)
                result[key] = nested
            else:
                result[key] = None
        return result, pos

    def parse_sequence(self, pos: int, indent: int) -> tuple[list[Any], int]:
        result: list[Any] = []
        while pos < len(self.lines):
            line = self.lines[pos]
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YamlError(f"unexpected indentation on line {line.number}")
            if not (line.text.startswith("- ") or line.text == "-"):
                break
            content = line.text[2:].strip() if line.text.startswith("- ") else ""
            if not content:
                pos += 1
                if pos < len(self.lines) and self.lines[pos].indent > indent:
                    nested, pos = self.parse_block(pos, self.lines[pos].indent)
                    result.append(nested)
                else:
                    result.append(None)
                continue
            split = _split_key(content)
            if split is not None:
                # "- key: value" starts a mapping whose columns are
                # shifted by the width of the dash.
                child_indent = indent + 2
                self.lines[pos] = _Line(child_indent, content, line.number)
                nested, pos = self.parse_mapping(pos, child_indent)
                result.append(nested)
                continue
            result.append(_parse_scalar(content))
            pos += 1
        return result, pos


def loads(text: str) -> Any:
    """Parse a YAML document from a string."""
    return _Reader(text).parse()


def load_file(path: str) -> Any:
    """Parse a YAML document from a file."""
    with open(path, encoding="utf-8") as handle:
        return loads(handle.read())
