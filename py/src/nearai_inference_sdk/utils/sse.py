"""SSE record parsing shared by decryption and completion receipts."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class SseLine:
    content: str
    ending: str


def _line_endings(value: str | bytes) -> Iterator[tuple[int, int]]:
    # SSE recognizes only CR, LF and CRLF, unlike str.splitlines().
    endings = (
        re.finditer(rb'\r\n?|\n', value)
        if isinstance(value, bytes)
        else re.finditer(r'\r\n?|\n', value)
    )
    for ending in endings:
        yield ending.span()


def sse_record_ranges(
    value: str | bytes, *, eof: bool = False
) -> Iterator[tuple[int, int, int]]:
    """Yield each complete record's start, blank-line start and exclusive end."""
    record_start = line_start = 0
    for start, end in _line_endings(value):
        # A final CR may be the first half of a CRLF split across chunks.
        if not eof and end == len(value) and value[start:end] in ('\r', b'\r'):
            break
        if start == line_start:
            yield record_start, start, end
            record_start = end
        line_start = end


def split_sse_lines(value: str) -> list[SseLine]:
    lines = []
    start = 0
    for stop, end in _line_endings(value):
        lines.append(SseLine(value[start:stop], value[stop:end]))
        start = end
    if start < len(value):
        lines.append(SseLine(value[start:], ''))
    return lines


def get_sse_data(line: str) -> str | None:
    if line == 'data':
        return ''
    if not line.startswith('data:'):
        return None
    value = line[len('data:') :]
    return value.removeprefix(' ')


def sse_fields(lines: list[SseLine]) -> tuple[str | None, list[str]]:
    """Keep the last event name and all data fields, including empty ones."""
    event = None
    data = []
    for line in lines:
        if (value := get_sse_data(line.content)) is not None:
            data.append(value)
        elif line.content == 'event':
            event = ''
        elif line.content.startswith('event:'):
            event = line.content[len('event:') :].removeprefix(' ')
    return event, data
