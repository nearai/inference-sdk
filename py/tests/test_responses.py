"""Responses creation and exact Gateway receipts, including native SSE shapes."""

from __future__ import annotations

import hashlib
import json
import traceback

import httpx
import openai
import pytest
from eth_account.messages import encode_defunct

from nearai_inference_sdk import ApiError, VerificationError

from .support.gateway import BASE_URL, MODEL, ChunkStream, Gateway
from .support.ohttp import OhttpGateway
from .support.paths import SHARED_FIXTURES
from .support.stream_receipts import stream_receipt_cases

FIXTURES = SHARED_FIXTURES / 'responses'


class ResponsesGateway(Gateway):
    def __init__(self, *, streaming=False, ohttp=False, **kwargs):
        super().__init__(kind='gateway', **kwargs)
        self.streaming = streaming
        self.oblivious = OhttpGateway(handler=self.handle_inner) if ohttp else None
        self.outer_requests = 0
        self.tamper = False
        self.missing_id = False
        self.status = 200
        self.raw = (
            FIXTURES / ('response.sse' if streaming else 'response.json')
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
        if request.url.path != '/v1/responses':
            return await super().handle(request)
        assert self.gateway_requests > 0
        assert request.headers['authorization'] == 'Bearer test-key'
        assert request.headers['x-no-aliasing'] == 'true'
        assert 'x-client-pub-key' not in request.headers
        self.completion_requests.append(request)
        text = f'{hashlib.sha256(request.content).hexdigest()}:{hashlib.sha256(self.raw).hexdigest()}'
        if self.kind == 'provider_tee':
            text = f'{MODEL}:{text}'
        signature = (
            self.key.sign(text.encode()).signature.hex()
            if self.signing_algo == 'ed25519'
            else self.key.sign_message(encode_defunct(text=text)).signature.hex()
        )
        self.signatures['resp_fixture'] = {
            'text': text,
            'signature': signature,
            'signing_algo': self.signing_algo,
            'signing_address': self.address,
            'signature_kind': self.kind,
        }
        visible = (
            self.raw.replace(b'Original', b'Tampered') if self.tamper else self.raw
        )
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


async def test_clear_response_cache_allows_reusing_response_id(monkeypatch):
    gateway = ResponsesGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        first = await client.responses.create(model=MODEL, input='hello', store=False)
        await client.verify_response(first.id)
        client.clear_response_cache()
        with pytest.raises(ApiError) as error:
            await client.verify_response(first.id)
        assert error.value.failure.code == 'api.completion_not_found'
        next_response = await client.responses.create(
            model=MODEL, input='hello', store=False
        )
        await client.verify_response(next_response.id)


@pytest.mark.parametrize(
    'streaming,ohttp,signing_algo',
    [
        (False, False, 'ed25519'),
        (True, False, 'ecdsa'),
        (True, True, 'ed25519'),
    ],
)
async def test_responses_wire_receipts(monkeypatch, streaming, ohttp, signing_algo):
    gateway = ResponsesGateway(
        streaming=streaming, ohttp=ohttp, signing_algo=signing_algo
    )
    if ohttp:
        gateway.metadata = {'providerType': 'openai', 'attestationSupported': False}
    gateway.install(monkeypatch)
    input_items = [
        {
            'type': 'function_call',
            'call_id': 'prior',
            'name': 'weather',
            'arguments': '{}',
        },
        {
            'type': 'function_call_output',
            'call_id': 'prior',
            'output': '{"temperature":20}',
        },
    ]
    async with gateway.client(e2ee=False, ohttp=ohttp) as client:
        result = await client.responses.create(
            model=MODEL, input=input_items, store=False, stream=streaming
        )
        if streaming:
            events = [event async for event in result]
            assert events[-1].response.id == 'resp_fixture'
            assert any(
                event.type == 'response.function_call_arguments.delta'
                for event in events
            )
        else:
            assert result.id == 'resp_fixture'
            assert result.output[2].arguments == '{"city":"UTF-8 City é € 🌍"}'
        receipt = await client.verify_response('resp_fixture')
        assert receipt.signature_kind == 'gateway'
        assert receipt.signature.signer.signing_algo == signing_algo
        assert receipt.signature.signed_text.endswith(
            hashlib.sha256(gateway.raw).hexdigest()
        )
        assert (
            json.loads(gateway.completion_requests[0].content)['input'] == input_items
        )
        assert len(gateway.completion_requests) == 1
        assert gateway.outer_requests == int(ohttp)
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('msg_1')


@pytest.mark.parametrize('streaming', [False, True])
async def test_responses_tamper(monkeypatch, streaming):
    gateway = ResponsesGateway(streaming=streaming)
    gateway.tamper = True
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'responses', json={'model': MODEL, 'input': 'Hi'}
            )
        )
        await response.aread()
        with pytest.raises(VerificationError, match='signature.payload_mismatch'):
            await client.verify_response('resp_fixture')


async def test_responses_require_gateway_receipt(monkeypatch):
    gateway = ResponsesGateway()
    gateway.kind = 'provider_tee'
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        await client.responses.create(model=MODEL, input='Hi')
        with pytest.raises(VerificationError, match='signature.kind_mismatch'):
            await client.verify_response('resp_fixture')
    assert gateway.model_requests == [MODEL]
    assert (
        gateway.completion_requests[0].headers['x-model-pub-key'] == gateway.public_key
    )
    assert gateway.signature_requests == 1


async def test_responses_json_requires_an_id(monkeypatch):
    gateway = ResponsesGateway()
    gateway.missing_id = True
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'responses', json={'model': MODEL, 'input': 'Hi'}
            )
        )
        with pytest.raises(ApiError, match='api.invalid_response'):
            await response.aread()
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('resp_fixture')
    assert gateway.signature_requests == 0


async def test_invalid_stream_id_omits_response_data_from_errors(monkeypatch):
    gateway = ResponsesGateway(streaming=True)
    gateway.raw = (
        b'data: {"type":"response.created","response":{"id":"resp_fixture"}}\n\n'
        b'data: {"type":"response.completed","response":{"output":"private text"}}\n\n'
    )
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(
            httpx.Request('POST', BASE_URL + 'responses', json={'model': MODEL})
        )
        for read in (response.aread, lambda: client.verify_response('resp_fixture')):
            with pytest.raises(ApiError) as caught:
                await read()
            assert caught.value.failure.code == 'api.invalid_response'
            assert caught.value.cause is None
            assert 'private text' not in ''.join(
                traceback.format_exception(caught.value)
            )
    assert gateway.signature_requests == 0


@pytest.mark.parametrize('ending, error', stream_receipt_cases('responses'))
async def test_responses_stream_identity_contract(monkeypatch, ending, error):
    gateway = ResponsesGateway(streaming=True)
    gateway.raw = (
        b'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_fixture","status":"in_progress"}}\n\n'
        + ending
        + (b'data: tail\n\n\xff' if error is None and ending else b'')
    )
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        if error is None:
            async with await client.responses.create(
                model=MODEL, input='Hi', stream=True
            ) as stream:
                async for event in stream:
                    if event.type != 'response.created':
                        break
            receipt = await client.verify_response('resp_fixture')
            assert receipt.id == 'resp_fixture'
            assert receipt.signature_kind == 'gateway'
            assert receipt.signature.signed_text == (
                f'{hashlib.sha256(gateway.completion_requests[0].content).hexdigest()}:'
                f'{hashlib.sha256(gateway.raw).hexdigest()}'
            )
        else:
            response = await client.send(
                httpx.Request(
                    'POST', BASE_URL + 'responses', json={'model': MODEL, 'input': 'Hi'}
                )
            )
            with pytest.raises(ApiError) as read_error:
                await response.aread()
            assert read_error.value.failure.code == error
            with pytest.raises(ApiError) as verification_error:
                await client.verify_response('resp_fixture')
            assert verification_error.value.failure.code == error
        for unrelated_id in ('msg_1', 'event_only', 'other'):
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response(unrelated_id)
    assert gateway.signature_requests == (1 if error is None else 0)
    assert len(gateway.completion_requests) == 1


@pytest.mark.parametrize('native', [False, True], ids=['raw', 'provider'])
async def test_responses_http_error(monkeypatch, native):
    gateway = ResponsesGateway()
    gateway.status = 400
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        if native:
            with pytest.raises(openai.APIStatusError) as raised:
                await client.responses.create(model=MODEL, input='Hi')
            assert raised.value.status_code == 400
        else:
            response = await client.send(
                httpx.Request(
                    'POST', BASE_URL + 'responses', json={'model': MODEL, 'input': 'Hi'}
                )
            )
            assert response.status_code == 400
            await response.aclose()
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('resp_fixture')
    assert gateway.signature_requests == 0


async def test_responses_reject_unsupported_paths_and_e2ee_before_io(monkeypatch):
    gateway = ResponsesGateway()
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=True) as encrypted,
        gateway.client(e2ee=False) as plain,
    ):
        for client, url in [
            (encrypted, BASE_URL + 'responses'),
            (plain, BASE_URL + 'responses/resp_fixture'),
            (plain, 'https://other.test/v1/responses'),
        ]:
            with pytest.raises(ApiError, match='api.invalid_input'):
                await client.send(
                    httpx.Request('POST', url, json={'model': MODEL, 'input': 'Hi'})
                )
    assert gateway.gateway_requests == 0
    assert not gateway.completion_requests
