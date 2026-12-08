"""Exercise the published TypeSafe SDK against the verified HTTPX2 adapter."""

import asyncio
import json

import httpx2
import pytest
import typesafe_sdk as typesafe

from nearai_inference_sdk import ApiError, SystemOneDecision, VerificationError

from .support.gateway import BASE_URL, MODEL
from .support.systemone import BOX_BOUNDS, IMAGE_PART, REQUEST, DecisionGateway


def official_client(client):
    return typesafe.AsyncTypeSafeClient(
        api_key='external-key',
        base_url=BASE_URL.removesuffix('v1/'),
        http_client=client.httpx2_client,
        model=MODEL,
        compression=False,
        retry=typesafe.RetryPolicy(max_retries=0),
        timeout=httpx2.Timeout(60),
    )


def decision(client):
    return client.system_one(
        model=MODEL,
        state={'message': 'Charged twice — please help 🌎'},
        questions={
            'useful': typesafe.Noul(instructions='Is this useful?'),
            'action': typesafe.Choice(
                instructions='Choose an action.',
                criteria={'keep': 'Use it', 'skip': None},
            ),
            'quality': typesafe.Score(
                instructions='Rate quality.', criteria=['low', 'high']
            ),
        },
        extra_headers={'x-model-pub-key': 'stale', 'x-client-pub-key': 'stale'},
    )


async def test_native_requires_a_model(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(TypeError, match='model'):
            await client.system_one(REQUEST['state'], REQUEST['questions'])
    assert not gateway.requests


async def test_system_one_preserves_null_and_zero_token_counts(monkeypatch):
    gateway = DecisionGateway()
    gateway.usage = {'input_tokens': None, 'output_tokens': 0}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        decision = await client.system_one(**REQUEST)
        assert decision.usage.model_dump() == gateway.usage


async def test_native_custom_response_model_keeps_the_decision_id(monkeypatch):
    class Decision(SystemOneDecision):
        action: typesafe.ChoiceAnswer

    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(**REQUEST, response_model=Decision)
        assert result.action.choice == 'keep'
        assert (
            await client.verify_response(result.decision_id)
        ).id == result.decision_id


@pytest.mark.parametrize('model', ['default', 'official', 'custom'])
async def test_optional_box_confidence_preserves_original_receipt(monkeypatch, model):
    class Decision(SystemOneDecision):
        region: typesafe.BoxAnswer

    gateway = DecisionGateway()
    gateway.answers = {'region': {'type': 'box', 'box': BOX_BOUNDS}}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(
            model=MODEL,
            state='photo',
            questions={'region': typesafe.Box(instructions='Locate the object')},
            response_model={
                'default': None,
                'official': typesafe.SystemOneResponse,
                'custom': Decision,
            }[model],
        )
        assert result.boxes['region'].confidence is None
        assert result.raw_http_response.request.url.path == gateway.requests[0].url.path
        if model == 'custom':
            assert result.region.confidence is None
        assert result.raw_http_response.json()['answers'] == gateway.answers
        assert (
            await client.verify_response(result.decision_id)
        ).id == result.decision_id


@pytest.mark.parametrize('api', ['native', 'official'])
async def test_typesafe_images_sent_as_json_and_box_receipt_verified(monkeypatch, api):
    gateway = DecisionGateway()
    gateway.answers = {'region': {'type': 'box', 'box': BOX_BOUNDS, 'confidence': 0.82}}
    gateway.install(monkeypatch)
    png, jpeg = 'iVBORw0KGgo=', '/9j/2Q=='
    inline = typesafe.Image.from_base64(png)
    async with (
        gateway.client(e2ee=False) as client,
        official_client(client) as typesafe_client,
    ):
        sdk = client if api == 'native' else typesafe_client
        result = await sdk.system_one(
            model=MODEL,
            state=[IMAGE_PART, inline, '<photo>'],
            assets={'<photo>': typesafe.Image.from_base64(jpeg)},
            questions={'region': typesafe.Box(instructions='Locate the rectangle')},
        )
        assert result.boxes['region'].box.top == BOX_BOUNDS['top']
        receipt_id = result.raw_http_response.headers['x-generation-id']
        verified = await client.verify_response(receipt_id)
        assert verified.signature_kind == 'gateway'
    assert gateway.requests[0].headers['content-type'] == 'application/json'
    sent = json.loads(gateway.requests[0].content)
    assert sent['state'] == [IMAGE_PART, str(inline), '<photo>']
    assert sent['questions']['region'] == {
        'type': 'box',
        'instructions': 'Locate the rectangle',
    }
    assert sent['assets'] == {
        str(inline): {'type': 'image', 'format': 'png', 'data_base64': png},
        '<photo>': {'type': 'image', 'format': 'jpeg', 'data_base64': jpeg},
    }
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('kind', ['gateway', 'provider_tee'])
@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
@pytest.mark.parametrize('encoding', ['gzip', 'br'])
async def test_typesafe_sdk_shares_preflight_and_retains_receipts_after_close(
    monkeypatch, kind, signing_algo, encoding
):
    gateway = DecisionGateway(signing_algo, kind)
    gateway.response_encoding = encoding
    gateway.body_id = 'not-the-receipt-id'
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        async with official_client(client) as typesafe_client:
            first, second = await asyncio.gather(
                decision(typesafe_client), decision(client)
            )
            assert second.model_dump() == first.model_dump()
            assert (
                second.decision_id
                == second.raw_http_response.headers['x-generation-id']
            )
            assert first.nouls['useful'].noul == 0.9
            assert first.choices['action'].choice == 'keep'
            assert first.scores['quality'].score == 1
            first.answers.clear()  # Parsed data is separate from signed bytes.
        for result in (first, second):
            response = result.raw_http_response
            assert 'content-encoding' not in response.headers
            assert int(response.headers['content-length']) == len(response.content)
            receipt_id = response.headers['x-generation-id']
            verified = await client.verify_response(receipt_id)
            assert verified.id == receipt_id
            assert verified.signature_kind == kind
        with pytest.raises(ApiError):
            await client.verify_response('not-the-receipt-id')
        # Closing the official client closes only its borrowed adapter.
        third = await client.system_one(**REQUEST)
        await client.verify_response(third.decision_id)
    assert gateway.gateway_requests == 1
    assert len(gateway.requests) == 3
    for request in gateway.requests:
        assert request.headers['authorization'] == 'Bearer test-key'
        assert request.headers['x-no-aliasing'] == 'true'
        assert request.headers['accept-encoding'] == 'identity'
        assert request.headers.get('x-model-pub-key') == (
            gateway.public_key if kind == 'provider_tee' else None
        )
        assert 'x-client-pub-key' not in request.headers


@pytest.mark.parametrize('fault', ['tamper', 'signer'])
async def test_typesafe_sdk_receipt_rejects_changed_bytes_or_another_signer(
    monkeypatch, fault
):
    gateway = DecisionGateway(kind='provider_tee')
    gateway.response_encoding = 'br'
    gateway.response_fault = 'tamper' if fault == 'tamper' else None
    gateway.use_alternate_signer = fault == 'signer'
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=False) as client,
        official_client(client) as typesafe_client,
    ):
        result = await decision(typesafe_client)
        with pytest.raises(VerificationError):
            await client.verify_response(
                result.raw_http_response.headers['x-generation-id']
            )
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('fault', ['status', 'id'])
async def test_typesafe_sdk_does_not_retry_failed_decisions(monkeypatch, fault):
    gateway = DecisionGateway()
    gateway.response_fault = fault
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=False) as client,
        official_client(client) as typesafe_client,
    ):
        with pytest.raises(ApiError):
            await decision(typesafe_client)
        with pytest.raises(ApiError) as missing:
            await client.verify_response('systemone-1')
        assert missing.value.failure.code == 'api.completion_not_found'
    assert len(gateway.requests) == 1
    assert gateway.signature_requests == 0


@pytest.mark.parametrize('option', ['e2ee', 'ohttp'])
async def test_typesafe_sdk_rejects_encryption_before_preflight(monkeypatch, option):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    options = {'e2ee': False, option: True}
    async with (
        gateway.client(**options) as client,
        official_client(client) as typesafe_client,
    ):
        with pytest.raises(ApiError) as raised:
            await decision(typesafe_client)
        assert raised.value.failure.code == 'api.invalid_input'
    assert gateway.headers == []


async def test_typesafe_sdk_does_not_send_on_failed_preflight(monkeypatch):
    gateway = DecisionGateway(kind='provider_tee')
    gateway.omit_public_key = True
    gateway.install(monkeypatch)
    async with (
        gateway.client(e2ee=False) as client,
        official_client(client) as typesafe_client,
    ):
        with pytest.raises(VerificationError) as raised:
            await decision(typesafe_client)
        assert raised.value.failure.code == 'e2ee.model_public_key_required'
    assert gateway.requests == []
