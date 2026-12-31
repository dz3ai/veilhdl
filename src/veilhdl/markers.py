from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import MalformedEnvelopeError
from .pragmas import iter_lines


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    content: str


_MARKER_RE = re.compile(
    r"^[ \t]*(?P<style>`pragma[ \t]+protect|`protect)[ \t]+(?P<kind>begin|end)[ \t]*$",
    re.IGNORECASE,
)


def load_regions(text: str) -> tuple[Region, ...]:
    """Locate balanced protect begin/end regions with exact replacement spans."""
    regions: list[Region] = []
    open_begin = None
    open_style = None
    for line_number, line in enumerate(iter_lines(text), start=1):
        match = _MARKER_RE.match(line.content)
        if not match:
            continue
        kind = match.group("kind").lower()
        style = " ".join(match.group("style").lower().split())
        if kind == "begin":
            if open_begin is not None:
                raise MalformedEnvelopeError(f"nested protect begin marker at line {line_number}")
            open_begin = line
            open_style = style
            continue
        if open_begin is None:
            raise MalformedEnvelopeError(f"protect end marker without begin at line {line_number}")
        if style != open_style:
            raise MalformedEnvelopeError(f"mismatched protect pragma styles at line {line_number}")
        content = text[open_begin.end : line.start]
        if content == "":
            raise MalformedEnvelopeError(f"empty protected region ending at line {line_number}")
        regions.append(Region(start=open_begin.start, end=line.end, content=content))
        open_begin = None
        open_style = None

    if open_begin is not None:
        raise MalformedEnvelopeError("unclosed protect begin marker")
    return tuple(regions)
