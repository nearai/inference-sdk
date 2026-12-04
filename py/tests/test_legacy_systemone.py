"""Decision requests preserve the public protocol and verify exact signed bytes."""

import asyncio
import json

import pytest

from nearai_inference_sdk import (
    ApiError,
    VerifiedModelCompletionResult,
)
from nearai_inference_sdk.types.legacy_systemone import SystemOneRequest

from .support.gateway import MODEL
from .support.systemone import (
    BOX_BOUNDS,
    IMAGE_PART,
    IMAGE_REQUEST,
    REQUEST,
    DecisionGateway,
)


@pytest.mark.parametrize('confidence', [{}, {'confidence': None}, {'confidence': 0.82}])
@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
async def test_box_images_preserve_bytes_and_verify_receipts(
    monkeypatch, confidence, signing_algo
):
    gateway = DecisionGateway(signing_algo)
    answer = {
        'type': 'box',
        'box': {**BOX_BOUNDS, 'future': 'preserved'},
        'future': {'preserved': True},
        **confidence,
    }
    gateway.answers = {'region': answer, 'present': {'type': 'noul', 'noul': 0.98}}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.systemone.create(IMAGE_REQUEST)
        assert json.loads(gateway.requests[0].content) == IMAGE_REQUEST
        assert result.data['answers']['region'] == answer
        result.data['answers']['region']['box']['top'] = 0
        verified = await client.verify_response(result.decision_id)
        assert verified.signature_kind == 'gateway'
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('entrypoint', ['native', 'httpx', 'httpx2'])
@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
async def test_json_assets_preserve_references_and_receipt_bytes(
    monkeypatch, entrypoint, signing_algo
):
    request: SystemOneRequest = {
        'model': MODEL,
        'assets': {'<photo>': {'format': 'png', 'data_base64': 'ZmFrZS1pbWFnZQ=='}},
        'state': {'<photo>': ['<photo>', IMAGE_PART]},
        'questions': {
            'region': {'type': 'box', 'instructions': 'Locate <photo> — now'},
            'match': {
                'type': 'score',
                'instructions': 'Rate the match.',
                'criteria': ['Different', '<photo>'],
            },
        },
    }
    legend = {'0': 'Different', '1': '<photo>'}
    gateway = DecisionGateway(signing_algo)
    gateway.answers = {
        'region': {'type': 'box', 'box': BOX_BOUNDS},
        'match': {
            'type': 'score',
            'score': 1,
            'confidence': 0.9,
            'probabilities': {'0': 0.1, '1': 0.9},
            'legend': legend,
        },
    }
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        if entrypoint == 'native':
            body = json.dumps(request).encode()
            result = await client.systemone.create(request)
            assert result.data['answers']['match']['legend'] == legend
            receipt_id = result.decision_id
        else:
            body = (json.dumps(request, ensure_ascii=False, indent=2) + '\n').encode()
            http_client = (
                client.http_client if entrypoint == 'httpx' else client.httpx2_client
            )
            response = await http_client.post(
                client.base_url + 'systemone',
                headers={'content-type': 'application/json'},
                content=body,
            )
            assert response.json()['answers']['match']['legend'] == legend
            receipt_id = response.headers['x-generation-id']
        assert gateway.requests[0].content == body
        assert (await client.verify_response(receipt_id)).signature_kind == 'gateway'
    assert len(gateway.requests) == 1


@pytest.mark.parametrize(
    'answer',
    [
        {'type': 'box'},
        {'type': 'box', 'box': None},
        {'type': 'box', 'box': {'bottom': 1, 'left': 0, 'right': 1}},
        *[
            {'type': 'box', 'box': {**BOX_BOUNDS, 'top': top}}
            for top in (None, True, '0.31', float('inf'))
        ],
        {'type': 'box', 'box': BOX_BOUNDS, 'confidence': '0.82'},
    ],
)
async def test_malformed_box_is_not_retained_or_retried(monkeypatch, answer):
    gateway = DecisionGateway()
    gateway.answers = {'region': answer}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError, match='api.invalid_response'):
            await client.systemone.create(IMAGE_REQUEST)
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('systemone-1')
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
@pytest.mark.parametrize('kind', ['gateway', 'provider_tee'])
async def test_decisions_verify_exact_bytes_with_the_selected_signer(
    monkeypatch, signing_algo, kind
):
    gateway = DecisionGateway(signing_algo, kind)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.systemone.create(
            REQUEST,
            headers={
                'Authorization': 'Bearer ignored',
                'Content-Length': '0',
                'Content-Encoding': 'gzip',
                'Transfer-Encoding': 'chunked',
                'Trailer': 'Digest',
                'Content-MD5': 'old',
                'Digest': 'old',
                'Content-Digest': 'old',
                'Repr-Digest': 'old',
            },
        )
        assert result.decision_id == 'systemone-1'
        assert 'id' not in result.data
        result.data['answers']['useful']['noul'] = 0  # Does not alter captured bytes.
        verified, concurrent = await asyncio.gather(
            client.verify_response(result.decision_id),
            client.verify_response(result.decision_id),
        )
        assert verified.signature_kind == kind
        assert verified.id == result.decision_id
        if kind == 'provider_tee':
            assert (
                VerifiedModelCompletionResult(
                    id=verified.id,
                    signature=verified.signature,
                    attestations=verified.attestations,
                    attestation=verified.attestation,
                )
                == verified
            )
        assert concurrent is verified
        assert await client.verify_response(result.decision_id) is verified
    assert len(gateway.requests) == 1
    assert all(
        headers['authorization'] == 'Bearer test-key' for headers in gateway.headers
    )
    assert gateway.requests[0].headers.get('x-model-pub-key') == (
        gateway.public_key if kind == 'provider_tee' else None
    )
    assert 'x-client-pub-key' not in gateway.requests[0].headers
    assert gateway.signature_requests == 1
    sent = gateway.requests[0]
    assert json.loads(sent.content) == REQUEST
    assert sent.headers['content-length'] == str(len(sent.content))
    for name in (
        'content-encoding',
        'transfer-encoding',
        'trailer',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
    ):
        assert name not in sent.headers


@pytest.mark.parametrize('fault', ['status', 'id', 'probability', 'json'])
async def test_invalid_decision_response_never_replays_inference(monkeypatch, fault):
    gateway = DecisionGateway()
    gateway.response_fault = fault
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as raised:
            await client.systemone.create(REQUEST)
        assert not raised.value.retryable
        assert 'private state' not in str(raised.value)
    assert len(gateway.requests) == 1


@pytest.mark.parametrize(
    ('options', 'body'),
    [
        ({'e2ee': True}, REQUEST),
        ({'e2ee': False, 'ohttp': True}, REQUEST),
        ({'e2ee': False}, {**REQUEST, 'stream': True}),
    ],
)
async def test_unsupported_decision_modes_fail_before_preflight(
    monkeypatch, options, body
):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(**options) as client:
        with pytest.raises(ApiError) as raised:
            await client.systemone.create(body)
        assert raised.value.failure.code == 'api.invalid_input'
    assert gateway.gateway_requests == 0
    assert gateway.requests == []


@pytest.mark.parametrize(
    'model_fields',
    [{}, {'model': ''}, {'model': None}, {'model': 1}, {'model': '.'}, {'model': '..'}],
)
async def test_invalid_decision_model_fails_before_preflight(monkeypatch, model_fields):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    request = {key: value for key, value in REQUEST.items() if key != 'model'}
    request.update(model_fields)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as raised:
            await client.systemone.create(request)
        assert raised.value.failure.code == 'api.invalid_input'
        assert raised.value.failure.details['field'] == 'model'
    assert gateway.gateway_requests == 0
    assert gateway.model_requests == []
    assert gateway.requests == []


@pytest.mark.parametrize(
    'headers',
    [
        {'x-tenant': 'invalid\nvalue'},
        {'invalid name': 'value'},
        pytest.param({'x-tenant': 'non-ascii-€'}, id='non-ascii-header-value'),
        {'x-tenant': ' leading'},
        {'x-tenant': 'trailing '},
        {'x-tenant': '\tleading'},
        {'x-tenant': 'trailing\t'},
    ],
)
async def test_invalid_decision_headers_fail_before_preflight(monkeypatch, headers):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as raised:
            await client.systemone.create(REQUEST, headers=headers)
        assert raised.value.failure.code == 'api.invalid_input'
        assert raised.value.failure.details['field'] == 'headers'
    assert gateway.gateway_requests == 0
    assert gateway.model_requests == []
    assert gateway.requests == []


async def test_request_business_validation_is_left_to_the_server(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as raised:
            await client.systemone.create({**REQUEST, 'questions': {}})
        assert raised.value.failure.code == 'api.http_status'
        assert raised.value.failure.details['status'] == 422
    assert len(gateway.requests) == 1


@pytest.mark.parametrize(
    'header',
    ['content-encoding', 'content-md5', 'digest', 'content-digest', 'repr-digest'],
)
async def test_native_decisions_strip_configured_body_headers(monkeypatch, header):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    value = 'gzip' if header == 'content-encoding' else 'stale'

    async with gateway.client(e2ee=False, headers={header: value}) as client:
        result = await client.systemone.create(REQUEST)
        await client.verify_response(result.decision_id)

    assert header not in gateway.requests[0].headers


async def test_legacy_create_warns_at_the_call_site(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.warns(DeprecationWarning, match='system_one'):
            result = await client.systemone.create(REQUEST)
        assert result.decision_id
