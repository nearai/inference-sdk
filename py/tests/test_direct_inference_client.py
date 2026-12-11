import json

import httpx
import pytest

from nearai_inference_sdk import (
    DirectInferenceClient,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    VerificationError,
)

from .support.gateway import BASE_URL, MESSAGES, MODEL, Gateway


class DirectEndpoint(Gateway):
    def __init__(self):
        super().__init__()
        self.bad_sibling = False

    async def handle(self, request):
        if request.url.path == '/v1/attestation/report':
            assert 'model' not in request.url.params
            assert request.url.params['include_tls_fingerprint'] == 'false'
            self.model_requests.append('direct')
            root = {
                **self.attestation(request.url.params['nonce']),
                'model_name': MODEL,
            }
            self.bad_quote = self.bad_sibling
            sibling = {
                **self.attestation(request.url.params['nonce']),
                'model_name': MODEL,
            }
            body = {**root, 'all_attestations': [root, sibling]}
            return httpx.Response(200, json=body)
        response = await super().handle(request)
        if request.url.path.startswith('/v1/signature/'):
            signature = response.json()
            signature.pop('signature_kind')
            return httpx.Response(200, json=signature)
        return response

    def install(self, monkeypatch):
        super().install(monkeypatch)
        monkeypatch.setattr(
            DirectInferenceClient,
            '_create_direct_client',
            lambda _client, _fingerprints: httpx.AsyncClient(
                transport=httpx.MockTransport(self.handle)
            ),
        )

    def client(self, **options):
        return DirectInferenceClient(
            BASE_URL,
            signing_algo=self.signing_algo,
            model_verification=ModelVerificationOptions(
                verifiers=ModelAttestationVerifiers(tdx_quote=self.quotes.__getitem__)
            ),
            **options,
        )


async def test_direct_default_plaintext_chat_and_receipt(monkeypatch):
    endpoint = DirectEndpoint()
    endpoint.install(monkeypatch)
    async with endpoint.client() as client:
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        assert completion.choices[0].message.content == 'Hello back'
        result = await client.verify_response(completion.id)
        assert result.id == completion.id
        assert result.signature_kind == 'provider_tee'
        assert len(result.attestations) == 2
    request = endpoint.completion_requests[0]
    assert 'x-client-pub-key' not in request.headers
    assert json.loads(request.content)['messages'] == MESSAGES
    assert endpoint.model_requests == ['direct']


async def test_direct_preflight_rejects_an_invalid_sibling_before_chat(monkeypatch):
    endpoint = DirectEndpoint()
    endpoint.bad_sibling = True
    endpoint.install(monkeypatch)
    async with endpoint.client() as client:
        with pytest.raises(VerificationError) as raised:
            await client.send(
                httpx.Request(
                    'POST',
                    BASE_URL + 'chat/completions',
                    json={'model': MODEL, 'messages': MESSAGES},
                )
            )
        assert raised.value.failure.code == 'policy.debug_enabled'
    assert endpoint.completion_requests == []
