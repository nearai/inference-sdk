"""A verification resource owns its retries and can share a deadline."""

import asyncio
from unittest.mock import AsyncMock

import aiohttp
import pytest

from nearai_inference_sdk.transport import verification as fetch
from nearai_inference_sdk.transport.verification import FetchResponse


@pytest.mark.parametrize(
    ('status', 'headers', 'count'),
    [
        (408, {}, 3),
        (409, {}, 1),
        (425, {}, 1),
        (503, {'x-should-retry': 'false'}, 1),
        (404, {'x-should-retry': 'true'}, 1),
    ],
)
async def test_material_retry_policy(monkeypatch, status, headers, count):
    send = AsyncMock(
        return_value=FetchResponse(
            status=status, body=b'', headers={'retry-after': '0', **headers}
        )
    )
    monkeypatch.setattr(fetch, 'fetch', send)
    response = await fetch.fetch_material('https://example.test/material')
    assert response.status == status
    assert send.await_count == count


async def test_material_retry_interrupted_success_body(monkeypatch):
    send = AsyncMock(
        side_effect=[
            FetchResponse(status=408, headers={'retry-after': '2'}, body=b''),
            aiohttp.ClientPayloadError('truncated'),
            FetchResponse(status=200, body=b'ok'),
        ]
    )
    sleep = AsyncMock()
    monkeypatch.setattr(fetch, 'fetch', send)
    monkeypatch.setattr(asyncio, 'sleep', sleep)
    response = await fetch.fetch_material('https://example.test/material')
    assert response.body == b'ok'
    first, second = sleep.await_args_list
    assert first.args == (2,)
    assert 0.75 <= second.args[0] <= 1


async def test_shared_deadline_skips_retry_outside_remaining_budget(monkeypatch):
    response = FetchResponse(status=503, headers={'retry-after': '2'}, body=b'')
    send = AsyncMock(side_effect=[response, ConnectionResetError()])
    monkeypatch.setattr(fetch, 'fetch', send)
    sleep = AsyncMock()
    monkeypatch.setattr(asyncio, 'sleep', sleep)
    deadline = asyncio.get_running_loop().time() + 0.25
    result = await fetch.fetch_material('https://example.test/a', deadline=deadline)
    assert result.status == 503
    with pytest.raises(ConnectionResetError):
        await fetch.fetch_material('https://example.test/b', deadline=deadline)
    assert send.await_count == 2
    sleep.assert_not_awaited()
