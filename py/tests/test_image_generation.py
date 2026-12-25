"""Gateway image generation, encrypted delivery and signed wire bytes."""

import hashlib
import json
import secrets

import httpx
import openai
import pytest

from nearai_inference_sdk import (
    ApiError,
    E2eeModelKey,
    ImagesResponse,
    VerificationError,
)
from nearai_inference_sdk.core.e2ee import decrypt_e2ee_bytes_with_shared_secret
from nearai_inference_sdk.core.e2ee_v4 import (
    E2EE_V4_FRAME_KIND_RESPONSE,
    build_e2ee_v4_request_aad,
    decode_e2ee_v4_request_frame,
    encrypt_e2ee_v4_blob,
)

from .support.gateway import BASE_URL, MODEL, Gateway
from .support.gateway_ohttp import ObliviousGateway

PATH = '/v1/images/generations'
URL = BASE_URL + 'images/generations'
ID = 'img-test'
PROMPT = 'A small sailboat on a calm lake'
PARAMS = {'model': MODEL, 'prompt': PROMPT}
IMAGE = {'created': 123, 'data': [{'b64_json': 'aW1hZ2U='}]}


def install(monkeypatch, gateway, respond):
    original = gateway.handle

    async def handle(request):
        if request.url.path != PATH:
            return await original(request)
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
    # Indentation makes any re-serialization visible to receipt verification.
    body = json.dumps(payload, indent=2).encode()
    signed = f'{hashlib.sha256(request.content).hexdigest()}:{hashlib.sha256(body).hexdigest()}'
    if gateway.kind == 'provider_tee':
        signed = f'{MODEL}:{signed}'
    gateway.signatures[ID] = {
        'text': signed,
        'signature': gateway.key.sign(signed.encode()).signature.hex(),
        'signing_algo': gateway.signing_algo,
        'signing_address': gateway.address,
        'signature_kind': gateway.kind,
    }
    return httpx.Response(
        200, content=body, headers={'content-type': 'application/json'}
    )


def encrypted_image(gateway, request, expected, *, outer_id=ID, image=IMAGE):
    assert request.headers['x-model-pub-key'] == gateway.public_key
    assert request.headers['x-encryption-version'] == '4'
    assert 'x-key-mode' not in request.headers
    envelope = json.loads(request.content)
    assert set(envelope) == {'model', 'encrypted_request'}
    assert envelope['model'] == MODEL
    reply_key = E2eeModelKey(
        signing_algo='ed25519', public_key=request.headers['x-client-pub-key']
    )
    plaintext, secret = decrypt_e2ee_bytes_with_shared_secret(
        envelope['encrypted_request'],
        gateway.encryption_key,
        'encrypted_request',
        build_e2ee_v4_request_aad(reply_key, PATH, MODEL, False),
    )
    frame = decode_e2ee_v4_request_frame(plaintext)
    assert json.loads(frame.inner_json_bytes) == expected
    ciphertext = encrypt_e2ee_v4_blob(
        {**image, 'id': ID},
        reply_key,
        secret,
        frame.request_nonce,
        secrets.token_bytes(16),
        PATH,
        False,
        E2EE_V4_FRAME_KIND_RESPONSE,
        0,
        True,
    )
    return signed_response(
        gateway, request, {'id': outer_id, 'encrypted_response': ciphertext}
    )


@pytest.mark.parametrize('ohttp', [False, True])
async def test_generate_verifies_encrypted_wire_bytes(monkeypatch, ohttp):
    gateway = ObliviousGateway() if ohttp else Gateway()

    def respond(request):
        assert request.headers['x-test'] == 'image'
        expected = {**PARAMS, 'size': '1024x1024', 'seed': 42}
        return encrypted_image(gateway, request, expected)

    install(monkeypatch, gateway, respond)
    async with gateway.client(e2ee_version=4) as client:
        result = await client.images.generate(
            model=MODEL,
            prompt=PROMPT,
            size='1024x1024',
            extra_body={'seed': 42},
            extra_headers={'x-test': 'image'},
        )
        assert isinstance(result, ImagesResponse)
        assert result.data[0].b64_json == 'aW1hZ2U='
        receipt = await client.verify_response(result.id)
        assert receipt.signature_kind == 'provider_tee'
    if ohttp:
        assert len(gateway.outer_requests) == 1
        assert b'encrypted_request' not in gateway.outer_requests[0].content


async def test_encrypted_image_rejects_mismatched_receipt_id(monkeypatch):
    gateway = Gateway()
    install(
        monkeypatch,
        gateway,
        lambda request: encrypted_image(gateway, request, PARAMS, outer_id='other-id'),
    )
    async with gateway.client(e2ee_version=4) as client:
        with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
            await client.send(httpx.Request('POST', URL, json=PARAMS))
    assert gateway.signature_requests == 0


@pytest.mark.parametrize('with_id', [True, False])
async def test_openai_image_with_optional_gateway_receipt(monkeypatch, with_id):
    gateway = Gateway(kind='gateway')
    gateway.metadata['attestationSupported'] = False
    url = 'https://images.test/sailboat.png'

    def respond(request):
        assert json.loads(request.content) == {**PARAMS, 'response_format': 'url'}
        payload = {'created': 123, 'data': [{'url': url}]}
        if with_id:
            return signed_response(gateway, request, {**payload, 'id': ID})
        return httpx.Response(200, json=payload)

    install(monkeypatch, gateway, respond)
    async with (
        gateway.client(e2ee=False) as client,
        openai.AsyncOpenAI(
            api_key='unused', base_url=BASE_URL, http_client=client.http_client
        ) as api,
    ):
        result = await api.images.generate(
            model=MODEL, prompt=PROMPT, response_format='url'
        )
        assert result.data[0].url == url
        if with_id:
            assert (await client.verify_response(result.id)).signature_kind == 'gateway'
        else:
            assert getattr(result, 'id', None) is None
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response(ID)
            assert gateway.signature_requests == 0


async def test_plaintext_image_preserves_bytes_and_pins_model_key(monkeypatch):
    gateway = Gateway()
    body = json.dumps(PARAMS, indent=2).encode()

    def respond(request):
        assert request.content == body
        assert request.headers['x-model-pub-key'] == gateway.public_key
        return signed_response(gateway, request, {**IMAGE, 'id': ID})

    install(monkeypatch, gateway, respond)
    async with gateway.client(e2ee=False) as client:
        response = await client.send(httpx.Request('POST', URL, content=body))
        assert response.json() == {**IMAGE, 'id': ID}
        assert (await client.verify_response(ID)).signature_kind == 'provider_tee'


@pytest.mark.parametrize(
    ('options', 'params', 'field'),
    [
        ({'e2ee_version': 3}, PARAMS, 'e2ee'),
        ({'model_key_mode': 'ephemeral'}, PARAMS, 'e2ee'),
        ({'e2ee': False}, {**PARAMS, 'stream': True}, 'stream'),
        ({}, {'prompt': PROMPT}, 'request body'),
    ],
)
async def test_invalid_image_requests_fail_before_preflight(
    monkeypatch, options, params, field
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    async with gateway.build_client(**options) as client:
        with pytest.raises(ApiError) as raised:
            await client.send(httpx.Request('POST', URL, json=params))
    assert raised.value.failure.code == 'api.invalid_input'
    assert raised.value.failure.details['field'] == field
    assert gateway.gateway_requests == 0


@pytest.mark.parametrize(
    'response',
    [
        httpx.Response(200, json={'data': []}),
        httpx.Response(200, json={**IMAGE, 'id': ''}),
        httpx.Response(200, headers={'content-type': 'text/event-stream'}),
    ],
)
async def test_rejects_invalid_image_responses(monkeypatch, response):
    gateway = Gateway()
    install(monkeypatch, gateway, lambda _: response)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as raised:
            await client.send(httpx.Request('POST', URL, json=PARAMS))
    assert raised.value.failure.code == 'api.invalid_response'
    assert raised.value.failure.details['path'] == 'images/generations'


@pytest.mark.parametrize('encrypted', [False, True])
async def test_invalid_image_data_does_not_claim_receipt(monkeypatch, encrypted):
    gateway = Gateway()
    image = {**IMAGE, 'id': ID}

    def respond(request):
        if encrypted:
            return encrypted_image(gateway, request, PARAMS, image=image)
        return signed_response(gateway, request, image)

    install(monkeypatch, gateway, respond)
    async with gateway.build_client(e2ee=encrypted) as client:
        for invalid in (None, {}, {'url': '  '}, {'b64_json': ''}, {'url': 1}):
            image['data'] = [*IMAGE['data'], invalid]
            with pytest.raises(ApiError, match='api.invalid_response'):
                await client.send(httpx.Request('POST', URL, json=PARAMS))
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response(ID)
        assert gateway.signature_requests == 0
        image['data'] = IMAGE['data']
        result = await client.images.generate(**PARAMS)
        assert (await client.verify_response(result.id)).id == ID
