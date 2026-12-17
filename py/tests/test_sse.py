import codecs
import json

import pytest

from nearai_inference_sdk.utils.sse import (
    get_sse_event,
    get_sse_record_data,
    take_complete_sse_records,
)

from .support.paths import SHARED_FIXTURES

CASES = json.loads((SHARED_FIXTURES / 'sse-records.json').read_text())


def test_every_byte_split_preserves_sse_records_and_utf8():
    expected = [case['wire'] for case in CASES]
    wire = ''.join(expected).encode()
    for split in range(len(wire) + 1):
        decoder = codecs.getincrementaldecoder('utf-8')()
        first = take_complete_sse_records(decoder.decode(wire[:split]))
        last = take_complete_sse_records(
            first.pending + decoder.decode(wire[split:], final=True), eof=True
        )
        records = [r.value + r.separator for r in first.records + last.records]
        if last.pending:
            records.append(last.pending)
        assert records == expected, split


@pytest.mark.parametrize('case', CASES, ids=lambda c: c['name'])
def test_sse_fields(case):
    assert get_sse_event(case['wire']) == case['event']
    assert get_sse_record_data(case['wire']) == case['data']
