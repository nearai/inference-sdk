import json

import pytest

from nearai_inference_sdk.utils.sse import (
    split_sse_lines,
    sse_fields,
    sse_record_ranges,
)

from .support.paths import SHARED_FIXTURES

CASES = json.loads((SHARED_FIXTURES / 'sse-records.json').read_text())


def test_sse_records_preserve_wire_bytes_and_unterminated_tail():
    expected = [case['wire'].encode() for case in CASES]
    wire = b''.join(expected)
    records = list(sse_record_ranges(wire))
    assert [wire[start:end] for start, _, end in records] == expected[:-1]
    assert wire[records[-1][2] :] == expected[-1]


def test_byte_ranges_keep_split_crlf_and_non_utf8_bytes():
    first = 'data: 💡\u2028text\r\n'.encode()
    pending = first + b'\r'
    assert list(sse_record_ranges(pending)) == []
    assert list(sse_record_ranges(pending, eof=True)) == [(0, len(first), len(pending))]

    second = b'data: [DONE]\n'
    complete = pending + b'\n' + second + b'\n'
    wire = complete + b'\xff'
    records = [
        (wire[start:separator], wire[separator:end])
        for start, separator, end in sse_record_ranges(wire)
    ]
    assert records == [(first, b'\r\n'), (second, b'\n')]


@pytest.mark.parametrize('case', CASES, ids=lambda c: c['name'])
def test_sse_fields(case):
    event, fields = sse_fields(split_sse_lines(case['wire']))
    assert event == case['event']
    assert '\n'.join(fields) == case['data']
