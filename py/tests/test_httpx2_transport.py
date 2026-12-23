"""HTTPX and HTTPX2 adapters share the verified request pipeline."""

import asyncio
import gzip
import json

import brotli
import httpx
import httpx2
import pytest

from nearai_inference_sdk import ApiError, VerificationError

from .support.gateway import BASE_URL, MESSAGES, MODEL, ChunkStream, Gateway
from .support.gateway_ohttp import ObliviousGateway
from .support.paths import SHARED_FIXTURES
from .support.stream_receipts import get_sse_data_records
from .support.systemone import REQUEST, DecisionGateway

INVALID_DECISIONS = json.loads(
    (SHARED_FIXTURES / 'systemone-requests.json').read_text()
)


@pytest.mark.parametrize('adapter_name', ['http_client', 'httpx2_client'])
@pytest.mark.parametrize(
    'mode,kind,e2ee',
    [
        ('ed25519', 'gateway', False),
        ('ecdsa', 'provider_tee', True),
        ('ohttp', 'gateway', True),
    ],
)
async def test_adapter_json_and_sse_share_verification(
    monkeypatch, adapter_name, e2ee, kind, mode
):
    gateway = ObliviousGateway(kind) if mode == 'ohttp' else Gateway(mode, kind)
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=e2ee) as owner,
        getattr(owner, adapter_name) as adapter,
    ):
        url = owner.base_url + 'chat/completions'
        request = {'model': MODEL, 'messages': MESSAGES}
        response = await adapter.post(url, json=request)
        completion = response.json()
        assert completion['choices'][0]['message']['content'] == 'Hello back'
        assert (await owner.verify_response(completion['id'])).signature_kind == kind
        async with adapter.stream(
            'POST', url, json={**request, 'stream': True}
        ) as stream:
            records = get_sse_data_records((await stream.aread()).decode())
            first_chunk = json.loads(records[0])
        assert first_chunk['choices'][0]['delta']['content'] == 'Hello back'
        assert (await owner.verify_response(first_chunk['id'])).signature_kind == kind
    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert gateway.signature_requests == 2
    assert gateway.plaintexts == ['Hello', 'Hello']
    assert all(
        ('Hello' not in request.content.decode()) == e2ee
        for request in gateway.completion_requests
    )


@pytest.mark.parametrize('adapter_name', ['http_client', 'httpx2_client'])
async def test_failed_preflight_preserves_sdk_error(monkeypatch, adapter_name):
    gateway = Gateway()
    gateway.bad_quote = True
    gateway.install(monkeypatch)
    async with gateway.client() as owner, getattr(owner, adapter_name) as adapter:
        with pytest.raises(VerificationError) as raised:
            await adapter.post(
                BASE_URL + 'chat/completions',
                json={'model': MODEL, 'messages': MESSAGES},
            )
    assert raised.value.failure.code == 'policy.debug_enabled'
    assert gateway.completion_requests == []


@pytest.mark.parametrize('adapter_name', ['http_client', 'httpx2_client'])
@pytest.mark.parametrize('finish', ['cancel', 'timeout'])
async def test_stream_failure_closes_source_and_cannot_verify(
    monkeypatch, adapter_name, finish
):
    gateway = Gateway()
    handle = gateway.handle
    reading = asyncio.Event()
    closed = asyncio.Event()

    class FailingStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'data: {"id":"incomplete"}\n\n'
            if finish == 'timeout':
                raise httpx.ReadTimeout('stalled response')
            reading.set()
            await asyncio.Event().wait()

        async def aclose(self):
            closed.set()

    async def fail_chat(request):
        if request.url.path.endswith('/chat/completions'):
            return httpx.Response(
                200,
                headers={'content-type': 'text/event-stream'},
                stream=FailingStream(),
            )
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', fail_chat)
    gateway.install(monkeypatch)
    backend = httpx if adapter_name == 'http_client' else httpx2
    async with (
        gateway.client(e2ee=False) as owner,
        getattr(owner, adapter_name) as adapter,
    ):
        request = adapter.build_request(
            'POST',
            BASE_URL + 'chat/completions',
            json={'model': MODEL, 'messages': MESSAGES, 'stream': True},
        )
        response = await adapter.send(request, stream=True)
        try:
            chunks = response.aiter_bytes()
            assert await anext(chunks) == b'data: {"id":"incomplete"}\n\n'
            if finish == 'cancel':
                task = asyncio.create_task(anext(chunks))
                await asyncio.wait_for(reading.wait(), timeout=2)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(backend.ReadTimeout) as raised:
                    await anext(chunks)
                assert raised.value.request.url == request.url
            await asyncio.wait_for(closed.wait(), timeout=2)
            with pytest.raises(ApiError):
                await owner.verify_response('incomplete')
        finally:
            await response.aclose()
    assert gateway.signature_requests == 0


@pytest.mark.parametrize('buffered', [False, True])
@pytest.mark.parametrize('encoding', ['gzip', 'br'])
async def test_error_response_preserves_status_headers_and_decodes_once(
    monkeypatch, buffered, encoding
):
    gateway = Gateway()
    handle = gateway.handle
    payload = b'{"error":{"message":"busy","type":"overloaded"}}'
    compressed = (
        gzip.compress(payload) if encoding == 'gzip' else brotli.compress(payload)
    )

    async def reject_chat(request):
        if request.url.path.endswith('/chat/completions'):
            return httpx.Response(
                429,
                headers=[
                    ('content-encoding', encoding),
                    ('content-type', 'application/json'),
                    ('retry-after', '3'),
                    ('x-probe', 'a'),
                    ('x-probe', 'b'),
                ],
                **(
                    {'content': compressed}
                    if buffered
                    else {'stream': ChunkStream([compressed])}
                ),
            )
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', reject_chat)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as owner, owner.httpx2_client as adapter:
        response = await adapter.post(
            BASE_URL + 'chat/completions', json={'model': MODEL, 'messages': MESSAGES}
        )
        assert response.status_code == 429
        assert response.content == payload
        assert response.headers['retry-after'] == '3'
        assert response.headers.get_list('x-probe') == ['a', 'b']
        with pytest.raises(httpx2.HTTPStatusError):
            response.raise_for_status()


@pytest.mark.parametrize(
    'kind,signing_algo', [('gateway', 'ed25519'), ('provider_tee', 'ecdsa')]
)
async def test_bridge_preserves_bytes_query_headers_and_timeouts(
    monkeypatch, kind, signing_algo
):
    gateway = DecisionGateway(signing_algo, kind)
    gateway.install(monkeypatch)
    body = ('\n' + json.dumps(REQUEST, indent=2, ensure_ascii=False) + '\n').encode()
    url = BASE_URL + 'systemone?trace=a%2Fb&trace=%25&empty='
    timeout = httpx2.Timeout(3, read=7, write=5, pool=1)
    async with gateway.client(e2ee=False) as owner:
        async with owner.httpx2_client as adapter:
            response = await adapter.post(
                url,
                content=body,
                headers=[
                    ('content-type', 'application/json'),
                    ('x-probe', 'first'),
                    ('x-probe', 'second'),
                ],
                timeout=timeout,
            )
            verified = await owner.verify_response(response.headers['x-generation-id'])
            assert verified.signature_kind == kind
        sent = gateway.requests[0]
        assert sent.content == body
        assert sent.headers['authorization'] == 'Bearer test-key'
        assert sent.headers.get('x-model-pub-key') == (
            gateway.public_key if kind == 'provider_tee' else None
        )
        assert sent.url.raw_path == httpx2.URL(url).raw_path
        assert sent.headers.get_list('x-probe') == ['first', 'second']
        assert sent.extensions['timeout'] == timeout.as_dict()
        result = await owner.system_one(**REQUEST)
        await owner.verify_response(result.decision_id)
    assert gateway.gateway_requests == 1
    assert len(gateway.requests) == 2


async def test_bridge_cancels_body_read_before_preflight(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    started = asyncio.Event()
    closed = asyncio.Event()

    async def body():
        try:
            yield b'{'
            started.set()
            await asyncio.Event().wait()
        finally:
            closed.set()

    async with (
        gateway.client(e2ee=False) as owner,
        owner.httpx2_client as adapter,
    ):
        request = httpx2.Request(
            'POST',
            BASE_URL + 'systemone',
            content=body(),
            headers={'content-type': 'application/json'},
        )
        task = asyncio.create_task(adapter.send(request))
        await asyncio.wait_for(started.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=2)
    assert closed.is_set()
    assert gateway.headers == []


@pytest.mark.parametrize(
    'method,url,headers,body',
    [
        ('GET', BASE_URL + 'systemone', {}, b'{}'),
        ('POST', 'https://other.test/v1/systemone', {}, b'{}'),
        ('POST', BASE_URL + 'responses', {}, b'{}'),
    ],
)
async def test_raw_systemone_rejects_unsupported_input_before_io(
    monkeypatch, method, url, headers, body
):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=False) as client,
        client.httpx2_client as adapter,
    ):
        with pytest.raises(ApiError) as raised:
            await adapter.send(
                httpx2.Request(method, url, headers=headers, content=body)
            )
        assert raised.value.failure.code == 'api.invalid_input'
    assert gateway.headers == []


@pytest.mark.parametrize(
    'case', INVALID_DECISIONS, ids=[case['name'] for case in INVALID_DECISIONS]
)
async def test_raw_systemone_rejects_invalid_decision_before_preflight(
    monkeypatch, case
):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    headers = {'content-type': case['media']}
    if case['encoding']:
        headers['content-encoding'] = case['encoding']
    async with gateway.client(e2ee=False) as client, client.httpx2_client as adapter:
        with pytest.raises(ApiError) as raised:
            await adapter.send(
                httpx2.Request(
                    'POST',
                    BASE_URL + 'systemone',
                    headers=headers,
                    content=case['body'].encode(),
                )
            )
        assert raised.value.failure.code == 'api.invalid_input'
        assert not raised.value.retryable
        assert raised.value.failure.details == case['details']
    assert gateway.headers == []


async def test_systemone_keeps_configured_credentials(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with (
        gateway.client(
            api_key=None, e2ee=False, headers={'Api-Key': 'configured'}
        ) as client,
        client.httpx2_client as adapter,
    ):
        response = await adapter.post(
            BASE_URL + 'systemone',
            json=REQUEST,
            headers={
                'Api-Key': 'overridden',
                'Authorization': 'overridden',
                'Accept': 'text/plain',
            },
        )
        assert response.headers['x-generation-id']
    headers = gateway.requests[0].headers
    assert headers['api-key'] == 'configured'
    assert 'authorization' not in headers
    assert headers['accept'] == 'application/json'


async def test_raw_systemone_rejects_configured_compression(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)

    async with (
        gateway.client(e2ee=False, headers={'content-encoding': 'gzip'}) as client,
        client.httpx2_client as adapter,
    ):
        with pytest.raises(ApiError) as raised:
            await adapter.send(
                httpx2.Request('POST', BASE_URL + 'systemone', json=REQUEST)
            )

    assert raised.value.failure.code == 'api.invalid_input'
    assert gateway.headers == []


@pytest.mark.parametrize('fault', ['status', 'id'])
async def test_bridge_propagates_failure_without_retry(monkeypatch, fault):
    gateway = DecisionGateway()
    gateway.response_fault = fault
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=False) as owner,
        owner.httpx2_client as adapter,
    ):
        with pytest.raises(ApiError):
            await adapter.post(BASE_URL + 'systemone', json=REQUEST)
        with pytest.raises(ApiError) as missing:
            await owner.verify_response('systemone-1')
        assert missing.value.failure.code == 'api.completion_not_found'
    assert len(gateway.requests) == 1
    assert gateway.signature_requests == 0
