"""Read v4 stream records and validate the authenticated end or abort."""

import codecs
from collections.abc import AsyncIterator
from typing import Any

from ...utils.errors import ApiError, api_failure, verification_failure
from ...utils.sse import split_sse_lines, sse_fields, sse_record_ranges


def _stream_data(record: str) -> str | None:
    event, fields = sse_fields(split_sse_lines(record))
    if event == 'error':
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'sse_unauthenticated_error'}
        )
    # Ignore keep-alive comments, but reject empty data.
    if not fields:
        return None
    data = '\n'.join(fields)
    if not data:
        raise verification_failure('e2ee.decryption_failed', {'field': 'sse_chunk'})
    return data


def _stream_abort(error: object) -> ApiError:
    if not isinstance(error, dict):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_abort'}
        )
    message = error.get('message')
    kind = error.get('type')
    if (
        not isinstance(message, str)
        or not message
        or not isinstance(kind, str)
        or not kind
        or 'code' not in error
    ):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_abort'}
        )
    code = error['code']
    if code is not None and type(code) not in (str, int):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_abort'}
        )
    return api_failure(
        'api.stream_aborted',
        {
            'providerErrorType': kind,
            'providerErrorCode': '' if code is None else str(code),
            'providerMessage': message,
        },
    )


async def _stream_records(chunks: AsyncIterator[bytes]) -> AsyncIterator[str]:
    # A bad record must not discard authenticated events in the same chunk.
    decoder = codecs.getincrementaldecoder('utf-8-sig')()
    pending = b''
    text = ''
    try:
        async for raw in chunks:
            decoded = len(pending)
            pending += raw
            end = 0
            for _, _, end in sse_record_ranges(pending):
                yield text + decoder.decode(pending[decoded:end])
                decoded = end
                text = ''
            text += decoder.decode(pending[decoded:])
            pending = pending[end:]
        text += decoder.decode(b'', final=True)
        if text:
            yield text
    except UnicodeError as cause:
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'Chat Completions SSE response',
                'expected': 'valid UTF-8 server-sent events',
                'actual': 'invalid stream encoding',
            },
            cause=cause,
        ) from cause


async def stream_payloads(chunks: AsyncIterator[bytes]) -> AsyncIterator[str]:
    done = False
    async for record in _stream_records(chunks):
        if done:
            if record.strip():
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'sse_trailing_data'}
                )
            continue
        data = _stream_data(record)
        if data is None:
            continue
        if data == '[DONE]':
            done = True
        else:
            yield data
    if not done:
        raise verification_failure('e2ee.decryption_failed', {'field': 'encrypted_end'})


def verify_stream_end(
    field: str,
    payload: dict[str, Any],
    chunk_seq: int,
) -> None:
    count = payload.get('chunk_count')
    expected_fields = 1 if field == 'encrypted_end' else 2
    if len(payload) != expected_fields or type(count) is not int or count != chunk_seq:
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    if field == 'encrypted_abort':
        raise _stream_abort(payload.get('error'))
