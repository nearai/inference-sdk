"""Shared inference retry scenarios exercised through the Gateway client."""

import asyncio
import json
from collections import Counter
from pathlib import Path
from unittest.mock import AsyncMock

import anthropic
import httpx
import openai
import pytest

from nearai_inference_sdk import ApiError, get_sdk_error, typesafe

from .support.gateway import MESSAGES, MODEL, Gateway
from .support.systemone import REQUEST

CASES = json.loads(
    (
        Path(__file__).resolve().parents[2] / 'test-fixtures/inference-retry.json'
    ).read_text()
)


@pytest.mark.parametrize('endpoint', ['chat/completions', 'messages', 'responses'])
async def test_empty_response_fails_without_replay(monkeypatch, endpoint):
    class EmptyGateway(Gateway):
        async def handle(self, request):
            if request.url.path == '/v1/' + endpoint:
                self.completion_requests.append(request)
                return httpx.Response(204)
            return await super().handle(request)

    gateway = EmptyGateway()
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=False, max_retries=2) as client,
        client.http_client as http,
    ):
        with pytest.raises(ApiError) as error:
            await http.post(client.base_url + endpoint, json={'model': MODEL})
        assert error.value.failure.code == 'api.invalid_response'
    assert len(gateway.completion_requests) == 1
    assert gateway.model_requests == [MODEL]


@pytest.mark.parametrize('case', CASES['send_counts'])
async def test_inference_retry_send_count(monkeypatch, case):
    endpoint, stream = case['endpoint'], case['stream']
    count, override = case['client'], case['request']
    metadata_requests = []

    class FailingGateway(Gateway):
        async def handle(self, request):
            if request.url.path.startswith('/v1/model/'):
                metadata_requests.append(request.url.path)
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
        else:
            status_error = (
                anthropic.APIStatusError
                if endpoint == 'messages'
                else openai.APIStatusError
            )
            with pytest.raises(status_error) as caught:
                if endpoint == 'messages':
                    await api.messages.create(
                        model=MODEL, stream=stream, messages=MESSAGES, max_tokens=128
                    )
                elif endpoint == 'responses':
                    await api.responses.create(
                        model=MODEL, stream=stream, input='Hello'
                    )
                elif endpoint == 'embeddings':
                    await api.embeddings.create(model=MODEL, input='Hello')
                else:
                    assert endpoint == 'chat/completions'
                    await api.chat.completions.create(
                        model=MODEL, stream=stream, messages=MESSAGES
                    )
            assert caught.value.status_code == 503
        assert len(gateway.completion_requests) == case['sends']
        assert len({r.content for r in gateway.completion_requests}) == 1
        assert gateway.gateway_requests == 1
        assert metadata_requests == [f'/v1/model/{MODEL}']
        assert gateway.model_requests == [MODEL]
        assert gateway.signature_requests == 0


async def test_inference_retry_server_delay_and_exponential_backoff(monkeypatch):
    sleep = AsyncMock()
    monkeypatch.setattr(asyncio, 'sleep', sleep)
    gateway = Gateway()
    handle = gateway.handle
    attempts = 0

    async def busy(request):
        nonlocal attempts
        if request.url.path.endswith('/chat/completions'):
            attempts += 1
            if attempts == 1:
                return httpx.Response(503, headers={'retry-after-ms': '25'})
            if attempts < 4:
                return httpx.Response(503)
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', busy)
    gateway.install(monkeypatch)
    async with gateway.client(max_retries=3) as client, client.http_client as http:
        await http.post(
            client.base_url + 'chat/completions',
            json={'model': MODEL, 'messages': MESSAGES},
        )
    assert attempts == 4
    first, second, third = (
        call.args[0] for call in sleep.await_args_list if call.args[0]
    )
    assert first == 0.025
    assert 0.75 <= second <= 1
    assert 1.5 <= third <= 2


async def test_inference_retry_concurrent_limits(monkeypatch):
    gateway = Gateway()
    handle = gateway.handle
    attempts = Counter()
    both_started = asyncio.Barrier(2)

    async def busy(request):
        if request.url.path.endswith('/chat/completions'):
            tag = request.headers['x-test-call']
            attempts[tag] += 1
            if attempts[tag] == 1:
                await both_started.wait()
            return httpx.Response(503, headers={'retry-after': '0'})
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', busy)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client, asyncio.timeout(5):

        async def chat():
            with pytest.raises(openai.APIStatusError) as caught:
                await client.chat.completions.create(
                    model=MODEL,
                    messages=MESSAGES,
                    extra_headers={'x-test-call': 'chat'},
                )
            assert caught.value.status_code == 503

        request = httpx.Request(
            'POST',
            client.base_url + 'chat/completions',
            headers={'x-test-call': 'raw'},
            json={'model': MODEL, 'messages': MESSAGES},
        )
        _, response = await asyncio.gather(
            chat(), client.with_options(max_retries=2).send(request)
        )
        assert response.status_code == 503
        await response.aclose()

    assert attempts == {'chat': 1, 'raw': 3}
    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]


async def test_system_one_retry_policy_takes_precedence_over_with_options(monkeypatch):
    gateway = Gateway()
    handle = gateway.handle

    async def busy(request):
        if request.url.path.endswith('/systemone'):
            gateway.completion_requests.append(request)
            return httpx.Response(503, headers={'retry-after': '0'})
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', busy)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        retrying = client.with_options(max_retries=1)
        with pytest.raises(typesafe.TypeSafeInternalServerError):
            await retrying.system_one(**REQUEST)
        assert len(gateway.completion_requests) == 2
        with pytest.raises(typesafe.TypeSafeInternalServerError):
            await retrying.system_one(
                **REQUEST, retry=typesafe.RetryPolicy(max_retries=0)
            )
        assert len(gateway.completion_requests) == 3


async def test_inference_retry_cancel_during_retry_after(monkeypatch):
    gateway = Gateway()
    closed = asyncio.Event()
    original = gateway.handle
    sends = 0

    class Busy(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'busy'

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


async def test_inference_retry_timeout_exhausted(monkeypatch):
    gateway = Gateway()
    original = gateway.handle
    attempts = 0

    async def handle(request):
        nonlocal attempts
        if request.url.path == '/v1/chat/completions':
            attempts += 1
            raise httpx.ReadTimeout('timed out', request=request)
        return await original(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(max_retries=1) as client:
        with pytest.raises(openai.APITimeoutError) as caught:
            await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        failure = get_sdk_error(caught.value)
        assert isinstance(failure, ApiError)
        assert failure.failure.code == 'api.transport_failed'
        assert isinstance(failure.cause, httpx.ReadTimeout)
        assert attempts == 2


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


async def test_chat_override_preserves_cloud_retries(monkeypatch):
    gateway = Gateway()
    original = gateway.handle
    sends = Counter()

    async def handle(request):
        path = request.url.path
        if 'model' in request.url.params:
            path += '?model'
        sends[path] += 1
        if request.method == 'GET' and sends[path] == 1:
            return httpx.Response(503, headers={'retry-after': '0'})
        return await original(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(max_retries=1) as client:
        calls = client.with_options(max_retries=0)
        result = await calls.chat.completions.create(model=MODEL, messages=MESSAGES)
        receipt = await client.verify_response(result.id)
        assert receipt.id == result.id
        assert (await calls.verify_response(result.id)).id == result.id
    assert sends == {
        '/v1/attestation/report': 2,
        f'/v1/model/{MODEL}': 2,
        '/v1/attestation/report?model': 2,
        '/v1/chat/completions': 1,
        f'/v1/signature/{result.id}': 2,
    }


async def test_chat_retries_do_not_restart_exhausted_preflight(monkeypatch):
    gateway = Gateway()
    paths = []

    async def handle(request):
        paths.append(request.url.path)
        return httpx.Response(503, headers={'retry-after': '0'})

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(max_retries=1) as client:
        chat = client.with_options(max_retries=2).chat
        with pytest.raises(ApiError) as caught:
            await chat.completions.create(model=MODEL, messages=MESSAGES)
        failure = caught.value.failure
        assert failure.code == 'api.http_status'
        assert failure.details['resource'] == 'gateway_attestation'
        assert failure.details['status'] == 503
    assert paths == ['/v1/attestation/report'] * 2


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
