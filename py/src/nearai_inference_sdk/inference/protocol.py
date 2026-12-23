"""JSON used by inference requests, responses, and encrypted frames."""

from __future__ import annotations

import json
from typing import Any, Never


def _invalid_number(value: str) -> Never:
    raise ValueError(f'Invalid JSON number {value}')


def parse_json(data: bytes | str) -> Any:
    """Accept UTF-8 JSON and reject the non-standard NaN and Infinity literals."""
    if isinstance(data, bytes):
        data = data.decode('utf-8-sig')
    return json.loads(data, parse_constant=_invalid_number)
