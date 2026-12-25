"""Shared inference retry scenarios exercised through the Gateway client."""

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import anthropic
import httpx
import openai
import pytest

from nearai_inference_sdk import typesafe
from nearai_inference_sdk.core import retry

from .support.gateway import MESSAGES, MODEL, Gateway
from .support.systemone import REQUEST

CASES = json.loads(
    (
        Path(__file__).resolve().parents[2] / 'test-fixtures/inference-retry.json'
    ).read_text()
)


@pytest.mark.parametrize(
    ('endpoint', 'stream'),
    [(route['endpoint'], route['stream']) for route in CASES['routes']],
)
@pytest.mark.parametrize(
    ('count', 'override', 'sends'),
    [(case['client'], case['request'], case['sends']) for case in CASES['send_counts']],
)
async def test_inference_retry_send_count(
    monkeypatch, endpoint, stream, count, override, sends
):
    class FailingGateway(Gateway):
        async def handle(self, request):
            if request.url.path == '/v1/' + endpoint:
                self.completion_requests.append(request)
                return httpx.Response(
                    503,
                    headers={'retry-after-ms': '1'},
                    json={'error': {'message': 'fixture failure'}},
                )
            return await super().handle(request)

    gateway = FailingGateway()
    gateway.install(monkeypatch)
    async with gateway.client(
        e2ee=False, **({} if count is None else {'max_retries': count})
    ) as client:
        api = (
            client.with_options(max_retries=override)
            if override is not None
            else client
        )
        if endpoint == 'systemone':
            options = (
                {}
                if override is None
                else {'retry': typesafe.RetryPolicy(max_retries=override)}
            )
            with pytest.raises(typesafe.TypeSafeInternalServerError) as error:
                await client.system_one(**REQUEST, **options)
            assert error.value.status == 503
            assert len(gateway.completion_requests) == sends
            return
        with pytest.raises((openai.APIStatusError, anthropic.APIStatusError)) as caught:
            if endpoint == 'messages':
                await api.messages.create(
                    model=MODEL, stream=stream, messages=MESSAGES, max_tokens=128
                )
            elif endpoint == 'embeddings':
                await api.embeddings.create(model=MODEL, input='Hello')
            elif endpoint == 'images/generations':
                await api.images.generate(model=MODEL, prompt='A sailboat')
            elif endpoint == 'responses':
                await api.responses.create(model=MODEL, stream=stream, input='Hello')
            else:
                await api.chat.completions.create(
                    model=MODEL, stream=stream, messages=MESSAGES
                )
        assert caught.value.status_code == 503
        assert len(gateway.completion_requests) == sends


async def test_inference_retry_server_delay_and_exponential_backoff(monkeypatch):
    sleep = AsyncMock()
    monkeypatch.setattr(asyncio, 'sleep', sleep)
    send = AsyncMock(
        side_effect=[
            httpx.Response(503, headers={'retry-after-ms': '25'}),
            httpx.Response(503),
            httpx.Response(503),
            httpx.Response(200),
        ]
    )
    assert (await retry.retry_inference(3, send)).status_code == 200
    first, second, third = (call.args[0] for call in sleep.await_args_list)
    assert first == 0.025
    assert 0.75 <= second <= 1
    assert 1.5 <= third <= 2


async def test_inference_retry_concurrent_limits(monkeypatch):
    gateway = Gateway()
    handle = gateway.handle
    attempts = {'single': 0, 'retry': 0}
    both_started = asyncio.Event()

    async def busy(request):
        if request.url.path.endswith('/chat/completions'):
            tag = request.headers['x-test-call']
            attempts[tag] += 1
            if all(attempts.values()):
                both_started.set()
            await asyncio.wait_for(both_started.wait(), timeout=2)
            return httpx.Response(503, headers={'retry-after-ms': '1'})
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', busy)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        retrying = client.with_options(max_retries=2)

        async def send(api, tag):
            with pytest.raises(openai.APIStatusError) as caught:
                await api.chat.completions.create(
                    model=MODEL, messages=MESSAGES, extra_headers={'x-test-call': tag}
                )
            assert caught.value.status_code == 503

        await asyncio.gather(send(retrying, 'retry'), send(client, 'single'))

    assert attempts == {'single': 1, 'retry': 3}


async def test_inference_retry_cancel_during_retry_after(monkeypatch):
    gateway = Gateway()
    closed = asyncio.Event()
    original = gateway.handle
    sends = 0

    class Busy(httpx.AsyncByteStream):
        async def aclose(self):
            closed.set()

    async def handle(request):
        nonlocal sends
        if request.url.path == '/v1/chat/completions':
            sends += 1
            return httpx.Response(503, headers={'retry-after': '120'}, stream=Busy())
        return await original(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(max_retries=2) as client:
        task = asyncio.create_task(
            client.chat.completions.create(model=MODEL, messages=MESSAGES)
        )
        await asyncio.wait_for(closed.wait(), 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert sends == 1


@pytest.mark.parametrize('case', CASES['http_decisions'])
async def test_inference_retry_http_decision(monkeypatch, case):
    await check_retry_decision(
        monkeypatch, case['status'], case['headers'], case['sends']
    )


@pytest.mark.parametrize(
    'failure',
    [httpx.ConnectError('disconnected'), httpx.ReadTimeout('timed out')],
    ids=['disconnect', 'timeout'],
)
async def test_inference_retry_transport_failure(monkeypatch, failure):
    await check_retry_decision(monkeypatch, failure, {}, 2)


async def check_retry_decision(monkeypatch, failure, headers, sends):
    gateway = Gateway()
    original = gateway.handle
    attempts = 0

    async def handle(request):
        nonlocal attempts
        if request.url.path == '/v1/chat/completions':
            attempts += 1
            if attempts == 1:
                if isinstance(failure, Exception):
                    raise failure
                return httpx.Response(failure, headers={'retry-after': '0', **headers})
        return await original(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(max_retries=1) as client:
        call = client.chat.completions.create(model=MODEL, messages=MESSAGES)
        if sends == 1:
            with pytest.raises(openai.APIStatusError) as rejected:
                await call
            assert rejected.value.status_code == failure
        else:
            result = await call
            assert (await client.verify_response(result.id)).id == result.id
        assert attempts == sends


async def test_inference_retry_gateway_encrypted_chat(monkeypatch):
    gateway = Gateway()
    keys = []
    original = gateway.handle

    async def handle(request):
        if request.url.path == '/v1/chat/completions':
            keys.append(request.headers['x-client-pub-key'])
            if len(keys) == 1:
                return httpx.Response(429, headers={'retry-after-ms': '1'})
        return await original(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=True, max_retries=1) as client:
        result = await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        assert gateway.plaintexts == [MESSAGES[0]['content']]
        assert len(keys) == 2 and all(keys) and keys[0] != keys[1]
        assert (await client.verify_response(result.id)).id == result.id
