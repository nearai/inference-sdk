import json

import pytest

from nearai_inference_sdk.utils.sse import (
    split_sse_lines,
    sse_fields,
    sse_record_ranges,
)

from .paths import SHARED_FIXTURES


def get_sse_data_records(text: str) -> list[str]:
    records = []
    end = 0
    for start, separator, end in sse_record_ranges(text, eof=True):
        _, fields = sse_fields(split_sse_lines(text[start:separator]))
        records.append('\n'.join(fields))
    assert end == len(text), 'unterminated SSE record'
    return records


def stream_receipt_cases(endpoint, *, names=None):
    cases = json.loads((SHARED_FIXTURES / 'stream-receipts.json').read_text())
    return [
        pytest.param(
            c['event'] if 'event' in c else c['ending'].encode(),
            c['error'],
            id=c['name'],
        )
        for c in cases[endpoint]
        if names is None or c['name'] in names
    ]
