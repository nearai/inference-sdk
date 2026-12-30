"""Embedding protocol, encrypted delivery and exact response receipts."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets

import httpx
import pytest

import nearai_inference_sdk as sdk
from nearai_inference_sdk import (
    ApiError,
    ModelKey,
    VerificationError,
)
from nearai_inference_sdk.encryption.classical import (
    decrypt_e2ee_bytes_with_shared_secret,
)
from nearai_inference_sdk.encryption.v4.classical import (
    E2EE_V4_FRAME_KIND_RESPONSE,
    build_e2ee_v4_request_aad,
    encrypt_e2ee_v4_blob,
)
from nearai_inference_sdk.encryption.v4.frames import decode_e2ee_v4_request_frame

from .support.gateway import BASE_URL, MODEL, Gateway
from .support.gateway_ohttp import ObliviousGateway

PATH = '/v1/embeddings'
ID = 'emb-test'
ENCODED = 'AACAPwAAAMA='


def embedding_list(vector=ENCODED):
    return {
        'model': MODEL,
        'object': 'list',
        'usage': {'prompt_tokens': 2, 'total_tokens': 2},
        'data': [{'object': 'embedding', 'index': 0, 'embedding': vector}],
    }


def install(monkeypatch, gateway, respond, path=PATH):
    original = gateway.handle

    async def handle(request):
        if request.url.path != path:
            return await original(request)
        assert gateway.gateway_requests == 1
        assert request.headers['authorization'] == 'Bearer test-key'
        assert request.headers['x-no-aliasing'] == 'true'
        gateway.completion_requests.append(request)
        return respond(request)

    if isinstance(gateway, ObliviousGateway):
        gateway.ohttp_gateway.handler = handle
    else:
        monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)


def signed_response(gateway, request, payload):
    response = httpx.Response(200, json=payload)
    signed = f'{hashlib.sha256(request.content).hexdigest()}:{hashlib.sha256(response.content).hexdigest()}'
    if gateway.kind == 'provider_tee':
        signed = f'{MODEL}:{signed}'
    gateway.signatures[ID] = {
        'text': signed,
        'signature': gateway.key.sign(signed.encode()).signature.hex(),
        'signing_algo': gateway.signing_algo,
        'signing_address': gateway.address,
        'signature_kind': gateway.kind,
    }
    return response


@pytest.mark.parametrize('path', [PATH, '/v1/images/generations'])
@pytest.mark.parametrize('mode', ['client', 'ohttp', 'standalone'])
async def test_v4_verifies_encrypted_batch_wire_bytes(monkeypatch, mode, path):
    images = path == '/v1/images/generations'
    params = (
        {'model': MODEL, 'prompt': 'a sailboat'}
        if images
        else {'model': MODEL, 'input': [[1, 2]], 'dimensions': 2}
    )
    gateway = ObliviousGateway() if mode == 'ohttp' else Gateway()

    def respond(request):
        assert gateway.model_requests == [MODEL]
        assert request.headers['x-model-pub-key'] == gateway.public_key
        assert request.headers['x-encryption-version'] == '4'
        assert 'x-key-mode' not in request.headers
        envelope = json.loads(request.content)
        assert set(envelope) == {'model', 'encrypted_request'}
        assert envelope['model'] == MODEL
        reply_key = ModelKey(
            signing_algo='ed25519', public_key=request.headers['x-client-pub-key']
        )
        plaintext, secret = decrypt_e2ee_bytes_with_shared_secret(
            envelope['encrypted_request'],
            gateway.encryption_key,
            'encrypted_request',
            build_e2ee_v4_request_aad(reply_key, path, MODEL, False),
        )
        frame = decode_e2ee_v4_request_frame(plaintext)
        expected = params if images else {**params, 'encoding_format': 'base64'}
        assert json.loads(frame.inner_json_bytes) == expected
        payload = (
            {'created': 1, 'data': [{'b64_json': 'YQ=='}]}
            if images
            else embedding_list()
        )
        ciphertext = encrypt_e2ee_v4_blob(
            {**payload, 'id': ID},
            reply_key,
            secret,
            frame.request_nonce,
            secrets.token_bytes(16),
            path,
            False,
            E2EE_V4_FRAME_KIND_RESPONSE,
            0,
            True,
        )
        return signed_response(
            gateway, request, {'id': ID, 'encrypted_response': ciphertext}
        )

    install(monkeypatch, gateway, respond, path)
    if mode == 'standalone':
        options, deployment = await prepare_standalone(
            monkeypatch, gateway, e2ee=True, images=images
        )
        send = sdk.generate_image if images else sdk.create_embedding
        result = await send(**params, options=options)
        receipt = await sdk.verify_response(
            options.receipt,
            gateway=deployment.gateway,
            models=deployment.models,
            base_url=BASE_URL,
        )
    else:
        async with gateway.client(e2ee_version=4) as client:
            send = client.images.generate if images else client.embeddings.create
            result = await send(**params)
            receipt = await client.verify_response(result.id)
    if images:
        assert result.data[0].b64_json == 'YQ=='
    else:
        assert result.data[0].embedding == [1.0, -2.0]
        assert result.usage.total_tokens == 2
    assert result.id == ID
    assert receipt.signature_kind == 'provider_tee'
    assert gateway.signature_requests == 1
    if mode == 'ohttp':
        assert len(gateway.outer_requests) == 1
        outer = gateway.outer_requests[0]
        assert 'x-client-pub-key' not in outer.headers
        assert 'x-model-pub-key' not in outer.headers
        assert b'encrypted_request' not in outer.content


async def prepare_standalone(monkeypatch, gateway, *, e2ee=False, images=False):
    gateway.install_direct(monkeypatch)
    deployment = await sdk.verify_deployment(
        MODEL, options=gateway.deployment_options()
    )
    option_type = sdk.ImageGenerationOptions if images else sdk.EmbeddingOptions
    options = option_type(
        api_key='test-key',
        base_url=BASE_URL,
        max_retries=1,
        model_key=deployment.model_key,
        e2ee=e2ee,
        receipt=sdk.create_response_receipt(),
    )
    return options, deployment


async def test_standalone_float_embedding_verifies_the_successful_retry(monkeypatch):
    gateway = Gateway(kind='gateway')
    gateway.metadata['attestationSupported'] = False

    def respond(request):
        assert json.loads(request.content) == {
            'model': MODEL,
            'input': 'hello',
            'encoding_format': 'float',
        }
        if len(gateway.completion_requests) == 1:
            return httpx.Response(503, headers={'retry-after-ms': '1'})
        return signed_response(
            gateway, request, {**embedding_list([1.0, -2.0]), 'id': ID}
        )

    install(monkeypatch, gateway, respond)
    options, deployment = await prepare_standalone(monkeypatch, gateway)
    result = await sdk.create_embedding(
        model=MODEL,
        input='hello',
        encoding_format='float',
        options=options,
    )
    assert result.data[0].embedding == [1.0, -2.0]
    assert result.id == ID
    assert len(gateway.completion_requests) == 2
    assert gateway.gateway_requests == 1
    assert (
        await sdk.verify_response(
            options.receipt, gateway=deployment.gateway, base_url=BASE_URL
        )
    ).signature_kind == 'gateway'


async def test_standalone_base64_keeps_the_encoded_vector_and_receipt_id(monkeypatch):
    gateway = Gateway(kind='gateway')
    gateway.metadata['attestationSupported'] = False
    install(
        monkeypatch,
        gateway,
        lambda request: signed_response(
            gateway, request, {**embedding_list(), 'id': ID}
        ),
    )
    options, deployment = await prepare_standalone(monkeypatch, gateway)
    result = await sdk.create_embedding(
        model=MODEL,
        input=['hello'],
        encoding_format='base64',
        options=options,
    )
    assert result.data[0].embedding == ENCODED
    assert result.id == ID
    assert (
        await sdk.verify_response(
            options.receipt, gateway=deployment.gateway, base_url=BASE_URL
        )
    ).id == ID


@pytest.mark.parametrize(
    ('options', 'stream'),
    [
        ({'e2ee': True, 'e2ee_version': 3}, False),
        ({'e2ee': True, 'e2ee_version': 4, 'model_key_mode': 'ephemeral'}, False),
        ({'e2ee': True, 'e2ee_version': 4}, True),
        ({'e2ee': False}, True),
    ],
)
async def test_rejects_invalid_modes_before_preflight(monkeypatch, options, stream):
    gateway = Gateway()
    gateway.install(monkeypatch)
    async with gateway.client(**options) as client:
        request = httpx.Request(
            'POST',
            BASE_URL + 'embeddings',
            json={'model': MODEL, 'input': 'hello', 'stream': stream},
        )
        with pytest.raises(ApiError) as raised:
            await client.send(request)
    assert raised.value.failure.code == 'api.invalid_input'
    assert raised.value.failure.details['field'] == ('stream' if stream else 'e2ee')
    assert gateway.gateway_requests == 0


async def test_unsupported_encryption_fails_before_reading_embedding_input(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=True, e2ee_version=3) as client:
        request = httpx.Request('POST', BASE_URL + 'embeddings', content=b'{')
        with pytest.raises(ApiError) as raised:
            await client.send(request)
    assert raised.value.failure.details['field'] == 'e2ee'
    assert gateway.gateway_requests == 0


@pytest.mark.parametrize(
    ('encrypted', 'response'),
    [
        (False, httpx.Response(204, headers={'content-type': 'application/json'})),
        (False, httpx.Response(200, json={'data': [], 'id': ID})),
        (False, httpx.Response(200, json=embedding_list())),
        (False, httpx.Response(200, json={**embedding_list(), 'id': '  '})),
        (False, httpx.Response(200, json={**embedding_list(), 'id': ''})),
        (False, httpx.Response(200, json={**embedding_list(), 'id': None})),
        (False, httpx.Response(200, json={**embedding_list(), 'id': 1})),
        (False, httpx.Response(200, text=json.dumps(embedding_list()))),
        (
            False,
            httpx.Response(
                200,
                content=b'{"data":[NaN]}',
                headers={'content-type': 'application/json'},
            ),
        ),
        (
            True,
            httpx.Response(
                200,
                content=b'data: [DONE]\n\n',
                headers={'content-type': 'text/event-stream'},
            ),
        ),
    ],
)
async def test_rejects_malformed_embedding_responses(monkeypatch, encrypted, response):
    gateway = Gateway()
    install(monkeypatch, gateway, lambda request: response)
    async with gateway.client(e2ee=encrypted, e2ee_version=4) as client:
        request = httpx.Request(
            'POST', BASE_URL + 'embeddings', json={'model': MODEL, 'input': 'hello'}
        )
        with pytest.raises(ApiError) as raised:
            await (await client.send(request)).aread()
    assert raised.value.failure.code == 'api.invalid_response'
    assert len(gateway.completion_requests) == 1


async def test_malformed_embedding_leaves_id_available(monkeypatch):
    gateway = Gateway()

    def respond(request):
        payload = embedding_list()
        if len(gateway.completion_requests) == 1:
            payload['data'].append(None)
        return httpx.Response(200, json={**payload, 'id': ID})

    install(monkeypatch, gateway, respond)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(Exception) as raised:
            await client.embeddings.create(model=MODEL, input='hello')
        assert sdk.get_sdk_error(raised.value).failure.code == 'api.invalid_response'
        result = await client.embeddings.create(model=MODEL, input='hello')
        assert result.id == ID
    assert len(gateway.completion_requests) == 2


@pytest.mark.parametrize('cancel', [False, True], ids=['timeout', 'cancel'])
async def test_interrupted_embedding_closes_source_without_replay(monkeypatch, cancel):
    gateway = Gateway()
    reading = asyncio.Event()

    class PartialBody(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            yield b'{"id":"emb-test","data":['
            if cancel:
                reading.set()
                await asyncio.Event().wait()
            raise httpx.ReadTimeout('truncated embedding')

        async def aclose(self):
            self.closed = True

    body = PartialBody()
    install(
        monkeypatch,
        gateway,
        lambda _: httpx.Response(
            200, headers={'content-type': 'application/json'}, stream=body
        ),
    )
    async with gateway.client(e2ee=False, max_retries=2) as client:
        request = httpx.Request(
            'POST', BASE_URL + 'embeddings', json={'model': MODEL, 'input': 'hello'}
        )
        task = asyncio.create_task(client.send(request))
        if cancel:
            await asyncio.wait_for(reading.wait(), timeout=2)
            task.cancel()
        with pytest.raises(asyncio.CancelledError if cancel else httpx.ReadTimeout):
            await task
        assert body.closed
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response(ID)
    assert len(gateway.completion_requests) == 1
    assert gateway.signature_requests == 0


async def test_unattested_model_never_receives_encrypted_input(monkeypatch):
    gateway = Gateway()
    gateway.metadata['attestationSupported'] = False
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=True, e2ee_version=4) as client:
        request = httpx.Request(
            'POST', BASE_URL + 'embeddings', json={'model': MODEL, 'input': 'hello'}
        )
        with pytest.raises(VerificationError) as raised:
            await client.send(request)
    assert raised.value.failure.code == 'policy.model_attestation_required'
    assert gateway.completion_requests == []


async def test_plaintext_embedding_keeps_request_bytes_for_the_model_receipt(
    monkeypatch,
):
    gateway = Gateway()
    body = b'\xef\xbb\xbf' + f'{{ "input": "hello", "model": "{MODEL}" }}'.encode()

    def respond(request):
        assert request.content == body
        assert request.headers['x-model-pub-key'] == gateway.public_key
        assert 'x-key-mode' not in request.headers
        assert 'x-encryption-version' not in request.headers
        return signed_response(gateway, request, {**embedding_list(), 'id': ID})

    install(monkeypatch, gateway, respond)
    async with gateway.client(e2ee=False) as client:
        request = httpx.Request(
            'POST',
            BASE_URL + 'embeddings',
            headers={
                'content-type': 'application/json',
                'x-model-pub-key': 'stale',
                'x-encryption-version': '4',
                'x-key-mode': 'ephemeral',
            },
            content=body,
        )
        response = await client.send(request)
        await response.aread()
        assert response.json()['data'][0]['embedding'] == ENCODED
        assert (await client.verify_response(ID)).signature_kind == 'provider_tee'


async def test_ohttp_embedding_needs_the_final_chunk_before_retaining_a_receipt(
    monkeypatch,
):
    gateway = ObliviousGateway()
    gateway.ohttp_gateway.truncate_final_response = True

    def respond(request):
        return signed_response(gateway, request, {**embedding_list(), 'id': ID})

    install(monkeypatch, gateway, respond)
    async with gateway.client(e2ee=False) as client:
        request = httpx.Request(
            'POST', BASE_URL + 'embeddings', json={'model': MODEL, 'input': 'hello'}
        )
        with pytest.raises(VerificationError) as raised:
            await (await client.send(request)).aread()
        assert raised.value.failure.code == 'ohttp.decryption_failed'
        with pytest.raises(ApiError) as missing:
            await client.verify_response(ID)
        assert missing.value.failure.code == 'api.completion_not_found'
    assert gateway.signature_requests == 0
    assert b'hello' not in gateway.outer_requests[0].content
