from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .safety import has_unsafe_control_or_separator


class PragmaSyntaxError(ValueError):
    """Low-level protect pragma syntax could not be parsed."""


@dataclass(frozen=True)
class Line:
    start: int
    end: int
    content: str


@dataclass(frozen=True)
class Directive:
    kind: str | None
    values: dict[str, Any]


_PREFIX_RE = re.compile(
    r"^[ \t]*(?:`pragma[ \t]+protect|`protect)(?=[ \t]|$)(?P<body>.*)$",
    re.IGNORECASE,
)
_KIND_RE = re.compile(
    r"^(begin_protected|end_protected|key_block|data_block|key_public_key|begin|end|"
    r"begin_commonblock|end_commonblock|begin_toolblock|end_toolblock|rights_block|"
    r"begin_license|end_license)(?=$|[,\s])",
    re.IGNORECASE,
)
_TRAILING_KIND_RE = re.compile(r",\s*(?P<kind>key_block|data_block|key_public_key)\s*$", re.IGNORECASE)
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NO_ASSIGNMENT_KINDS = {"begin_protected", "end_protected", "begin", "end"}


def iter_lines(text: str) -> tuple[Line, ...]:
    """Return lines with exact offsets.

    Content excludes only the line ending. A single file-leading UTF-8 BOM is
    hidden from directive matching while offsets continue to cover the original
    text, so surrounding BOM-prefixed text is preserved on replacement.
    """
    lines: list[Line] = []
    offset = 0
    for raw in text.splitlines(keepends=True):
        if raw.endswith("\r\n"):
            content = raw[:-2]
        elif raw.endswith(("\n", "\r")):
            content = raw[:-1]
        else:
            content = raw
        if offset == 0 and content.startswith("\ufeff"):
            content = content[1:]
        lines.append(Line(offset, offset + len(raw), content))
        offset += len(raw)
    return tuple(lines)


class _AssignmentParser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.index = 0

    def _skip_ws(self) -> None:
        while self.index < len(self.text) and self.text[self.index] in " \t":
            self.index += 1

    def _peek(self) -> str | None:
        return self.text[self.index] if self.index < len(self.text) else None

    def _expect(self, expected: str) -> None:
        if self._peek() != expected:
            raise PragmaSyntaxError(f"expected {expected!r}")
        self.index += 1

    def _read_identifier(self) -> str:
        match = _IDENT_RE.match(self.text, self.index)
        if not match:
            raise PragmaSyntaxError("expected a property name")
        self.index = match.end()
        return match.group(0).lower()

    def _parse_quoted(self) -> str:
        self._expect('"')
        chars: list[str] = []
        while self.index < len(self.text):
            char = self.text[self.index]
            self.index += 1
            if char == '"':
                return "".join(chars)
            if has_unsafe_control_or_separator(char):
                raise PragmaSyntaxError(
                    "quoted pragma strings cannot contain control or separator characters"
                )
            if char == "\\":
                if self.index >= len(self.text):
                    raise PragmaSyntaxError("unterminated escape in quoted string")
                escaped = self.text[self.index]
                self.index += 1
                if escaped not in ('"', "\\"):
                    raise PragmaSyntaxError("only escaped quote and backslash are supported")
                chars.append(escaped)
            else:
                chars.append(char)
        raise PragmaSyntaxError("unterminated quoted string")

    def _parse_value(self) -> Any:
        char = self._peek()
        if char == '"':
            return self._parse_quoted()
        if char == "(":
            self.index += 1
            pairs = self._parse_pairs(terminator=")")
            self._expect(")")
            return _unique_mapping(pairs, "encoding tuple")
        if char is not None and char.isdigit():
            start = self.index
            while self._peek() is not None and self._peek().isdigit():
                self.index += 1
            return int(self.text[start : self.index])
        raise PragmaSyntaxError("expected a quoted string, integer, or parenthesized assignment")

    def _parse_pairs(self, terminator: str | None = None) -> list[tuple[str, Any]]:
        pairs: list[tuple[str, Any]] = []
        self._skip_ws()
        while True:
            if terminator is not None and self._peek() == terminator:
                return pairs
            if self.index >= len(self.text):
                if terminator is not None:
                    raise PragmaSyntaxError("unterminated parenthesized assignment")
                return pairs
            key = self._read_identifier()
            self._skip_ws()
            self._expect("=")
            self._skip_ws()
            value = self._parse_value()
            pairs.append((key, value))
            self._skip_ws()
            if self.index >= len(self.text):
                if terminator is not None:
                    raise PragmaSyntaxError("unterminated parenthesized assignment")
                return pairs
            char = self._peek()
            if char == ",":
                self.index += 1
                self._skip_ws()
                if self.index >= len(self.text) or (terminator is not None and self._peek() == terminator):
                    raise PragmaSyntaxError("trailing comma in assignment list")
                continue
            if terminator is not None and char == terminator:
                return pairs
            raise PragmaSyntaxError("expected a comma between assignments")


def _unique_mapping(pairs: list[tuple[str, Any]], context: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PragmaSyntaxError(f"duplicate {key!r} in {context}")
        result[key] = value
    return result


def parse_assignment_list(text: str) -> dict[str, Any]:
    parser = _AssignmentParser(text)
    parser._skip_ws()
    if parser._peek() is None:
        raise PragmaSyntaxError("empty assignment list")
    mapping = _unique_mapping(parser._parse_pairs(), "assignment list")
    parser._skip_ws()
    if parser._peek() is not None:
        raise PragmaSyntaxError("unexpected text after assignment list")
    return mapping


def parse_protect_line(content: str) -> Directive | None:
    match = _PREFIX_RE.match(content)
    if not match:
        return None
    body = match.group("body").strip()
    if not body:
        raise PragmaSyntaxError("protect pragma has no directive")

    kind_match = _KIND_RE.match(body)
    if kind_match:
        kind = kind_match.group(1).lower()
        rest = body[kind_match.end() :].strip()
        if kind in _NO_ASSIGNMENT_KINDS:
            if rest:
                raise PragmaSyntaxError(f"{kind} does not accept assignments")
            return Directive(kind=kind, values={})
        values = parse_assignment_list(rest) if rest else {}
        return Directive(kind=kind, values=values)

    trailing_match = _TRAILING_KIND_RE.search(body)
    if trailing_match:
        kind = trailing_match.group("kind").lower()
        values = parse_assignment_list(body[: trailing_match.start()].strip())
        return Directive(kind=kind, values=values)

    return Directive(kind=None, values=parse_assignment_list(body))
