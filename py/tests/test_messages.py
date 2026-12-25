"""Messages creation and exact Gateway receipts, including native SSE shapes."""

from __future__ import annotations

import hashlib
import json

import anthropic as ant
import httpx
import pytest
from eth_account.messages import encode_defunct

from nearai_inference_sdk import (
    ApiError,
    InferenceClient,
    VerificationError,
)

from .support.gateway import BASE_URL, MODEL, ChunkStream, Gateway
from .support.ohttp import OhttpGateway
from .support.paths import SHARED_FIXTURES
from .support.stream_receipts import stream_receipt_cases

FIXTURES = SHARED_FIXTURES / 'messages'
ERROR_HEADER_ENDING = b'event: error\ndata: {"type":"message_stop"}\n\n'


class MessagesGateway(Gateway):
    def __init__(self, *, streaming=False, ohttp=False, **kwargs):
        super().__init__(kind='gateway', **kwargs)
        self.metadata = {'providerType': 'anthropic', 'attestationSupported': False}
        self.streaming = streaming
        self.oblivious = OhttpGateway(handler=self.handle_inner) if ohttp else None
        self.outer_requests = 0
        self.tamper = False
        self.missing_id = False
        self.status = 200
        self.raw = (
            FIXTURES / ('message.sse' if streaming else 'message.json')
        ).read_bytes()

    async def handle(self, request):
        if request.url.path == '/ohttp':
            self.outer_requests += 1
            return await self.oblivious.handle(request)
        response = await self.handle_inner(request)
        if self.oblivious and request.url.path == '/v1/attestation/report':
            config = self.oblivious.key_config
            value = response.json()
            value['ohttp_attestation'] = {
                'signing_algo': 'ed25519',
                'signing_key': self.public_key,
                'key_config': config.hex(),
                'signature': self.key.sign(config).signature.hex(),
            }
            return httpx.Response(200, json=value)
        return response

    async def handle_inner(self, request):
        if request.url.path != '/v1/messages':
            return await super().handle(request)
        assert self.gateway_requests > 0
        assert request.headers['authorization'] == 'Bearer test-key'
        assert request.headers['x-no-aliasing'] == 'true'
        assert 'x-client-pub-key' not in request.headers
        assert 'x-model-pub-key' not in request.headers
        assert 'x-api-key' not in request.headers
        assert request.headers['anthropic-version']
        self.completion_requests.append(request)
        text = f'{hashlib.sha256(request.content).hexdigest()}:{hashlib.sha256(self.raw).hexdigest()}'
        if self.kind == 'provider_tee':
            text = f'{MODEL}:{text}'
        signature = (
            self.key.sign(text.encode()).signature.hex()
            if self.signing_algo == 'ed25519'
            else self.key.sign_message(encode_defunct(text=text)).signature.hex()
        )
        self.signatures['msg_fixture'] = {
            'text': text,
            'signature': signature,
            'signing_algo': self.signing_algo,
            'signing_address': self.address,
            'signature_kind': self.kind,
        }
        visible = self.raw.replace(b'Hello', b'Altered') if self.tamper else self.raw
        if self.missing_id:
            visible = (
                b'data: {"id":"item-only","item":{"id":"msg_1"}}\n\n'
                if self.streaming
                else b'{"output":[]}'
            )
        return httpx.Response(
            self.status,
            headers={
                'content-type': 'text/event-stream'
                if self.streaming
                else 'application/json'
            },
            stream=ChunkStream([visible[i : i + 7] for i in range(0, len(visible), 7)]),
        )


@pytest.mark.parametrize(
    'streaming,ohttp,signing_algo',
    [
        (False, False, 'ed25519'),
        (True, False, 'ecdsa'),
        (True, True, 'ed25519'),
    ],
)
async def test_messages_wire_receipts(monkeypatch, streaming, ohttp, signing_algo):
    gateway = MessagesGateway(
        streaming=streaming, ohttp=ohttp, signing_algo=signing_algo
    )
    if streaming:
        gateway.raw += b': signed trailing bytes\n\n'
    if ohttp:
        gateway.metadata = {'providerType': 'openai', 'attestationSupported': False}
    gateway.install(monkeypatch)
    input_items = [
        {
            'role': 'assistant',
            'content': [
                {'type': 'tool_use', 'id': 'prior', 'name': 'weather', 'input': {}}
            ],
        },
        {
            'role': 'user',
            'content': [
                {
                    'type': 'tool_result',
                    'tool_use_id': 'prior',
                    'content': '{"temperature":20}',
                }
            ],
        },
    ]
    async with gateway.client(e2ee=False, ohttp=ohttp) as client:
        result = await client.messages.create(
            model=MODEL, messages=input_items, max_tokens=128, stream=streaming
        )
        if streaming:
            events = []
            async with result:
                async for event in result:
                    events.append(event)
                    if event.type == 'message_stop':
                        break
            assert events[0].message.id == 'msg_fixture'
            assert events[-1].type == 'message_stop'
            assert any(event.type == 'content_block_delta' for event in events)
        else:
            assert result.id == 'msg_fixture'
            assert result.content[1].input == {'city': 'Beijing'}
        receipt = await client.verify_response('msg_fixture')
        assert receipt.signature_kind == 'gateway'
        assert receipt.signature.signer.signing_algo == signing_algo
        assert receipt.signature.signed_text.endswith(
            hashlib.sha256(gateway.raw).hexdigest()
        )
        assert (
            json.loads(gateway.completion_requests[0].content)['messages']
            == input_items
        )
        assert len(gateway.completion_requests) == 1
        assert gateway.outer_requests == int(ohttp)
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('toolu_fixture')


@pytest.mark.parametrize('streaming', [False, True])
async def test_messages_tamper(monkeypatch, streaming):
    gateway = MessagesGateway(streaming=streaming)
    gateway.tamper = True
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'messages', json={'model': MODEL, 'input': 'Hi'}
            )
        )
        await response.aread()
        with pytest.raises(VerificationError, match='signature.payload_mismatch'):
            await client.verify_response('msg_fixture')


async def test_messages_require_gateway_receipt(monkeypatch):
    gateway = MessagesGateway()
    gateway.kind = 'provider_tee'
    gateway.metadata = {'providerType': 'vllm', 'attestationSupported': True}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        await client.messages.create(
            model=MODEL, messages=[{'role': 'user', 'content': 'Hi'}], max_tokens=128
        )
        with pytest.raises(VerificationError, match='signature.kind_mismatch'):
            await client.verify_response('msg_fixture')
    assert gateway.model_requests == [MODEL]
    assert gateway.signature_requests == 1


@pytest.mark.parametrize('streaming', [False, True])
async def test_messages_missing_id(monkeypatch, streaming):
    gateway = MessagesGateway(streaming=streaming)
    gateway.missing_id = True
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'messages', json={'model': MODEL, 'input': 'Hi'}
            )
        )
        with pytest.raises(ApiError, match='api.invalid_response'):
            await response.aread()


@pytest.mark.parametrize('native', [False, True], ids=['raw', 'provider'])
async def test_messages_http_error(monkeypatch, native):
    gateway = MessagesGateway()
    gateway.status = 400
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        if native:
            with pytest.raises(ant.APIStatusError) as raised:
                await client.messages.create(
                    model=MODEL,
                    messages=[{'role': 'user', 'content': 'Hi'}],
                    max_tokens=128,
                )
            assert raised.value.status_code == 400
        else:
            response = await client.send(
                httpx.Request(
                    'POST', BASE_URL + 'messages', json={'model': MODEL, 'input': 'Hi'}
                )
            )
            assert response.status_code == 400
            await response.aclose()
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('msg_fixture')
    assert gateway.signature_requests == 0


async def test_messages_reject_unsupported_paths_and_e2ee_before_io(monkeypatch):
    gateway = MessagesGateway()
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=True) as encrypted,
        gateway.client(e2ee=False) as plain,
    ):
        for client, url in [
            (encrypted, BASE_URL + 'messages'),
            (plain, BASE_URL + 'messages/msg_fixture'),
            (plain, 'https://other.test/v1/messages'),
        ]:
            with pytest.raises(ApiError, match='api.invalid_input'):
                await client.send(
                    httpx.Request('POST', url, json={'model': MODEL, 'input': 'Hi'})
                )
    assert gateway.gateway_requests == 0
    assert not gateway.completion_requests


async def test_messages_cannot_verify_after_sdk_rejects_error_header(monkeypatch):
    gateway = MessagesGateway(streaming=True)
    gateway.raw = (
        b'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\n'
        + ERROR_HEADER_ENDING
    )
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        stream = await client.messages.create(
            model=MODEL,
            max_tokens=16,
            messages=[{'role': 'user', 'content': 'Hello'}],
            stream=True,
        )
        with pytest.raises(ant.APIStatusError):
            async with stream:
                async for event in stream:
                    assert event.type == 'message_start'
        with pytest.raises(ApiError, match='api.invalid_response'):
            await client.verify_response('msg_fixture')
    assert not gateway.signature_requests
    assert len(gateway.completion_requests) == 1


async def test_messages_close_before_completion(monkeypatch):
    gateway = MessagesGateway(streaming=True)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(
            httpx.Request('POST', BASE_URL + 'messages', json={'model': MODEL})
        )
        captured = b''
        async for chunk in response.aiter_bytes():
            captured += chunk
            if b'"output_tokens":0}}' in captured:
                break
        await response.aclose()
        with pytest.raises(ApiError):
            await client.verify_response('msg_fixture')
    assert len(gateway.completion_requests) == 1


async def test_messages_custom_prefix_and_protocol_headers(monkeypatch):
    from nearai_inference_sdk import InferenceClient

    requests = []

    async def send(self, request, *, provider_target):
        requests.append(request)
        return httpx.Response(
            200,
            request=request,
            json={'id': 'msg_custom', 'type': 'message', 'content': []},
        )

    monkeypatch.setenv('ANTHROPIC_CUSTOM_HEADERS', 'X-Provider-Only: ambient')
    monkeypatch.setattr('nearai_inference_sdk.inference.execute.Inference.send', send)
    async with InferenceClient(
        'test',
        base_url='https://gateway.test/custom/api/',
        headers={'anthropic-version': '2026-10-21'},
    ) as client:
        args = {
            'model': MODEL,
            'max_tokens': 8,
            'messages': [{'role': 'user', 'content': 'Hello'}],
        }
        await client.messages.create(
            **args,
            extra_headers={
                'anthropic-version': '2023-06-01',
                'anthropic-beta': 'test-beta',
            },
        )
        await client.with_options(max_retries=1).messages.create(**args)
    assert all(
        request.headers.get('x-provider-only') == 'ambient' for request in requests
    )
    assert str(requests[0].url) == 'https://gateway.test/custom/api/messages'
    assert requests[0].headers['anthropic-beta'] == 'test-beta'
    assert requests[0].headers['anthropic-version'] == '2023-06-01'
    assert requests[1].headers['anthropic-version'] == '2026-10-21'


@pytest.mark.parametrize('ending, error', stream_receipt_cases('messages'))
async def test_messages_stream_contract(monkeypatch, ending, error):
    gateway = MessagesGateway(streaming=True)
    visible = (
        b'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\n'
        + ending
    )
    gateway.raw = visible + (b'data: tail\n\n\xff' if error is None else b'')
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(
            httpx.Request('POST', BASE_URL + 'messages', json={'model': MODEL})
        )
        if error is None:
            assert await response.aread() == visible
            receipt = await client.verify_response('msg_fixture')
            assert receipt.id == 'msg_fixture'
            assert receipt.signature_kind == 'gateway'
        else:
            with pytest.raises(ApiError) as read_error:
                await response.aread()
            assert read_error.value.failure.code == error
            with pytest.raises(ApiError) as verification_error:
                await client.verify_response('msg_fixture')
            assert verification_error.value.failure.code == error
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('other')
    assert gateway.signature_requests == (1 if error is None else 0)
    assert len(gateway.completion_requests) == 1


async def test_messages_wrapped_sdk_error_without_io(monkeypatch):
    from nearai_inference_sdk import get_sdk_error

    gateway = MessagesGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=True) as client:
        with pytest.raises(Exception) as caught:
            await client.messages.create(model=MODEL, messages=[], max_tokens=1)
        assert get_sdk_error(caught.value).failure.code == 'api.invalid_input'
    assert gateway.gateway_requests == 0
    assert not gateway.completion_requests


@pytest.mark.parametrize('streaming', [False, True])
async def test_duplicate_id_preserves_original_receipt(monkeypatch, streaming):
    gateway = MessagesGateway(streaming=streaming)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:

        async def consume():
            response = await client.send(
                httpx.Request('POST', BASE_URL + 'messages', json={'model': MODEL})
            )
            return await response.aread()

        await consume()
        verified = await client.verify_response('msg_fixture')
        with pytest.raises(ApiError) as caught:
            await consume()
        assert caught.value.failure.code == 'api.duplicate_completion_id'
        assert await client.verify_response('msg_fixture') == verified
        assert gateway.signature_requests == 1
        assert len(gateway.completion_requests) == 2


@pytest.mark.parametrize('scenario', ['duplicate', 'cleared', 'unknown', 'disabled'])
async def test_malformed_message_stream_respects_receipt_cache(monkeypatch, scenario):
    gateway = MessagesGateway(streaming=True)
    gateway.install(monkeypatch)
    options = {'response_cache_time_to_live_ms': 0} if scenario == 'disabled' else {}
    async with gateway.client(e2ee=False, **options) as client:

        def send():
            return client.send(
                httpx.Request(
                    'POST', BASE_URL + 'messages', json={'model': MODEL, 'stream': True}
                )
            )

        if scenario == 'duplicate':
            first = await send()
            await first.aread()
            await client.verify_response('msg_fixture')
        gateway.raw = (
            b'data: invalid\n\n'
            if scenario == 'unknown'
            else b'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\n'
        )
        response = await send()
        if scenario == 'cleared':
            client.clear_response_cache()
        with pytest.raises(ApiError) as caught:
            await response.aread()
        if scenario == 'duplicate':
            assert caught.value.failure.code == 'api.duplicate_completion_id'
            assert (await client.verify_response('msg_fixture')).id == 'msg_fixture'
            assert gateway.signature_requests == 1
            assert len(gateway.completion_requests) == 2
        else:
            assert caught.value.failure.code == 'api.invalid_response'
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response('msg_fixture')
            assert gateway.signature_requests == 0
            assert len(gateway.completion_requests) == 1


@pytest.mark.parametrize('streaming', [False, True])
async def test_zero_response_ttl_disables_retention(monkeypatch, streaming):
    gateway = MessagesGateway(streaming=streaming)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False, response_cache_time_to_live_ms=0) as client:
        for _ in range(2):
            response = await client.send(
                httpx.Request('POST', BASE_URL + 'messages', json={'model': MODEL})
            )
            await response.aread()
            with pytest.raises(ApiError) as caught:
                await client.verify_response('msg_fixture')
            assert caught.value.failure.code == 'api.completion_not_found'
        assert not gateway.signature_requests


@pytest.mark.parametrize(
    'field', ['attestation_cache_time_to_live_ms', 'response_cache_time_to_live_ms']
)
def test_invalid_ttl_is_rejected(field):
    for value in [-1, float('nan'), float('inf'), -float('inf')]:
        with pytest.raises(ApiError) as caught:
            InferenceClient(**{field: value})
        assert caught.value.failure.code == 'api.invalid_input'
        assert caught.value.failure.details['field'] == field


@pytest.mark.parametrize('streaming', [False, True])
async def test_expired_id_can_be_reused_before_cleanup(monkeypatch, streaming):
    from nearai_inference_sdk.client import receipts

    gateway = MessagesGateway(streaming=streaming)
    gateway.install(monkeypatch)
    now = 1.0
    monkeypatch.setattr(receipts, 'monotonic', lambda: now)
    async with gateway.client(e2ee=False, response_cache_time_to_live_ms=100) as client:

        async def consume():
            response = await client.send(
                httpx.Request('POST', BASE_URL + 'messages', json={'model': MODEL})
            )
            await response.aread()

        await consume()
        await client.verify_response('msg_fixture')
        now = 1.1
        with pytest.raises(ApiError) as caught:
            await client.verify_response('msg_fixture')
        assert caught.value.failure.code == 'api.completion_not_found'
        await consume()
        await client.verify_response('msg_fixture')
        assert gateway.signature_requests == 2


async def test_messages_without_key_do_not_allow_unpinned_chat(monkeypatch):
    from unittest.mock import AsyncMock

    gateway = MessagesGateway()
    gateway.metadata = {'providerType': 'vllm', 'attestationSupported': True}
    original = gateway.handle
    missing = True

    async def handle(request):
        result = await original(request)
        if missing and request.url.params.get('model') == MODEL:
            value = result.json()
            del value['model_attestations'][0]['signing_public_key']
            return httpx.Response(200, json=value)
        return result

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    golden = AsyncMock()
    async with gateway.client(e2ee=False, golden_measurements=golden) as client:
        await client.messages.create(model=MODEL, messages=[], max_tokens=128)
        assert golden.await_args.args[1][0].signing_public_key is None
        assert 'x-model-pub-key' not in gateway.completion_requests[0].headers
        with pytest.raises(VerificationError, match='e2ee.model_public_key_required'):
            await client.verify_deployment(MODEL)
        chat = lambda: httpx.Request(
            'POST',
            BASE_URL + 'chat/completions',
            json={'model': MODEL, 'messages': [{'role': 'user', 'content': 'Hi'}]},
        )
        with pytest.raises(VerificationError, match='e2ee.model_public_key_required'):
            await client.send(chat())
        assert len(gateway.completion_requests) == 1
        missing = False
        await (await client.send(chat())).aread()
        assert (
            gateway.completion_requests[-1].headers['x-model-pub-key']
            == gateway.public_key
        )
