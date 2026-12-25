import hashlib
import json
import secrets
from typing import assert_type

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    Base64EmbeddingResponse,
    CreateEmbeddingResponse,
    E2eeModelKey,
    EmbeddingCreateParams,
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

PATH = '/v1/embeddings'
ID = 'emb-test'
ITEM = {'index': 0, 'object': 'embedding', 'embedding': 'AACAPwAAAMA='}


class EmbeddingGateway(Gateway):
    plaintext_reply = False
    include_id = False

    def __init__(self):
        super().__init__()
        self.data = [ITEM]

    async def handle(self, request):
        if request.url.path != PATH:
            return await super().handle(request)
        assert self.model_requests == [MODEL]
        assert 'x-stainless-raw-response' not in request.headers
        self.completion_requests.append(request)
        body = json.loads(request.content)
        usage = {'prompt_tokens': 2, 'total_tokens': 2}
        result = {
            'model': MODEL,
            'object': 'list',
            'data': self.data,
            'usage': usage,
        }
        if 'x-encryption-version' not in request.headers:
            assert body == {
                'model': MODEL,
                'input': [[1, 2]],
                'encoding_format': 'base64',
            }
            if self.include_id:
                return self.signed_response(request, {**result, 'id': ID})
            return httpx.Response(200, json=result)
        assert request.headers['x-encryption-version'] == '4'
        assert request.headers['x-model-pub-key'] == self.public_key
        assert sorted(body) == ['encrypted_request', 'model']
        reply = E2eeModelKey(
            signing_algo='ed25519', public_key=request.headers['x-client-pub-key']
        )
        plain, secret = decrypt_e2ee_bytes_with_shared_secret(
            body['encrypted_request'],
            self.encryption_key,
            'encrypted_request',
            build_e2ee_v4_request_aad(reply, PATH, MODEL, False),
        )
        frame = decode_e2ee_v4_request_frame(plain)
        assert json.loads(frame.inner_json_bytes) == {
            'model': MODEL,
            'input': 'hello',
            'dimensions': 2,
            'encoding_format': 'base64',
        }
        if self.plaintext_reply:
            return httpx.Response(200, json=result)
        result['id'] = ID
        ciphertext = encrypt_e2ee_v4_blob(
            result,
            reply,
            secret,
            frame.request_nonce,
            secrets.token_bytes(16),
            PATH,
            False,
            E2EE_V4_FRAME_KIND_RESPONSE,
            0,
            True,
        )
        return self.signed_response(
            request, {'id': ID, 'usage': usage, 'encrypted_response': ciphertext}
        )

    def signed_response(self, request, result):
        response = httpx.Response(200, json=result)
        text = f'{MODEL}:{hashlib.sha256(request.content).hexdigest()}:{hashlib.sha256(response.content).hexdigest()}'
        self.signatures[result['id']] = {
            'text': text,
            'signature': self.key.sign(text.encode()).signature.hex(),
            'signing_algo': self.signing_algo,
            'signing_address': self.address,
            'signature_kind': self.kind,
        }
        return response


async def test_embeddings_v4_and_wire_receipt(monkeypatch):
    gateway = EmbeddingGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee_version=4) as client:
        params: EmbeddingCreateParams = {
            'model': MODEL,
            'input': 'hello',
            'dimensions': 2,
        }
        result = await client.embeddings.create(**params)
        assert isinstance(result, CreateEmbeddingResponse)
        assert_type(result.data[0].embedding, list[float])
        assert result.data[0].embedding == [1.0, -2.0]
        assert result.usage.total_tokens == 2
        assert result.id == ID
        receipt = await client.verify_response(result.id)
        assert receipt.id == result.id
        assert receipt.signature_kind == 'provider_tee'
        assert gateway.signature_requests == 1
        gateway.plaintext_reply = True
        with pytest.raises(VerificationError):
            await client.send(
                httpx.Request(
                    'POST',
                    BASE_URL + 'embeddings',
                    json={
                        'model': MODEL,
                        'input': 'hello',
                        'dimensions': 2,
                        'encoding_format': 'base64',
                    },
                )
            )
        assert len(gateway.completion_requests) == 2


async def test_embeddings_without_receipt_id(monkeypatch):
    gateway = EmbeddingGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.with_options(max_retries=1).embeddings.create(
            model=MODEL, input=[[1, 2]], encoding_format='base64'
        )
        assert_type(result, Base64EmbeddingResponse)
        assert_type(result.data[0].embedding, str)
        assert result.data[0].embedding == 'AACAPwAAAMA='
        raw = result.model_dump_json(warnings='error')
        assert json.loads(raw)['data'][0]['embedding'] == 'AACAPwAAAMA='
        assert result.usage.total_tokens == 2
        assert result.id is None
        assert gateway.signature_requests == 0


@pytest.mark.parametrize(
    ('encrypted', 'response'),
    [
        (False, httpx.Response(204)),
        (False, httpx.Response(200, json={'data': []})),
        (False, httpx.Response(200, text='{"data":[{}]}')),
        (
            True,
            httpx.Response(
                200,
                text='data: [DONE]\n\n',
                headers={'content-type': 'text/event-stream'},
            ),
        ),
    ],
)
async def test_embeddings_reject_invalid_responses(monkeypatch, encrypted, response):
    class InvalidGateway(Gateway):
        async def handle(self, request):
            if request.url.path == PATH:
                return response
            return await super().handle(request)

    gateway = InvalidGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=encrypted, e2ee_version=4) as client:
        with pytest.raises(ApiError) as invalid:
            await client.send(
                httpx.Request(
                    'POST',
                    BASE_URL + 'embeddings',
                    json={'model': MODEL, 'input': 'hello'},
                )
            )
        assert invalid.value.failure.code == 'api.invalid_response'


@pytest.mark.parametrize(
    ('version', 'mode', 'stream'),
    [(3, None, False), (4, 'ephemeral', False), (4, None, True)],
)
async def test_unsupported_modes_fail_before_preflight(
    monkeypatch, version, mode, stream
):
    gateway = EmbeddingGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee_version=version, model_key_mode=mode) as client:
        with pytest.raises(ApiError) as invalid:
            await client.send(
                httpx.Request(
                    'POST',
                    BASE_URL + 'embeddings',
                    json={'model': MODEL, 'input': 'hello', 'stream': stream},
                )
            )
    assert invalid.value.failure.code == 'api.invalid_input'
    assert not gateway.gateway_requests
    assert not gateway.model_requests
    assert not gateway.completion_requests
    assert not gateway.signature_requests


@pytest.mark.parametrize('encrypted', [False, True])
async def test_invalid_embeddings_do_not_claim_receipt(monkeypatch, encrypted):
    gateway = EmbeddingGateway()
    gateway.include_id = True
    gateway.install(monkeypatch)
    params = {'model': MODEL, 'encoding_format': 'base64', 'input': [[1, 2]]}
    if encrypted:
        params.update(input='hello', dimensions=2)
    async with gateway.build_client(e2ee=encrypted) as client:
        for invalid in (
            None,
            {},
            {'embedding': '  '},
            {'embedding': []},
            {'embedding': [1, True]},
            {'embedding': [1, '2']},
        ):
            gateway.data = [ITEM, invalid]
            with pytest.raises(ApiError, match='api.invalid_response'):
                await client.send(
                    httpx.Request('POST', BASE_URL + 'embeddings', json=params)
                )
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response(ID)
        assert gateway.signature_requests == 0
        gateway.data = [ITEM]
        result = await client.embeddings.create(**params)
        assert (await client.verify_response(result.id)).id == ID
