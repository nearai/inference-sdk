"""Decision requests preserve the public protocol and verify exact signed bytes."""

import json
from typing import get_type_hints, is_typeddict

import pytest

from nearai_inference_sdk import (
    ApiError,
    SystemOneAnswer,
    SystemOneQuestion,
    SystemOneRequest,
    SystemOneResponse,
    SystemOneResult,
)
from nearai_inference_sdk.types import systemone

from .support.paths import SHARED_FIXTURES
from .support.systemone import (
    BOX_BOUNDS,
    IMAGE_REQUEST,
    REQUEST,
    DecisionGateway,
)


def test_published_type_paths_match_the_legacy_result():
    assert systemone.SystemOneRequest is SystemOneRequest
    assert systemone.SystemOneResult is SystemOneResult
    assert systemone.SystemOneQuestion is SystemOneQuestion
    assert systemone.SystemOneAnswer is SystemOneAnswer
    assert systemone.SystemOneResponse is SystemOneResponse
    assert is_typeddict(systemone.SystemOneResponse)
    assert get_type_hints(SystemOneResult)['data'] is systemone.SystemOneResponse


async def test_preserves_body_and_receipt_ids(monkeypatch):
    gateway = DecisionGateway()
    gateway.response_body = (SHARED_FIXTURES / 'systemone-legacy.json').read_bytes()
    gateway.decision_id = 'receipt-id'
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.systemone.create(
            {
                'model': 'vendor/model',
                'state': 'hello',
                'questions': {'q': {'type': 'noul', 'instructions': 'OK?'}},
            }
        )
        assert result.data == json.loads(gateway.response_body)
        assert result.decision_id == 'receipt-id'
        assert (
            await client.verify_response(result.decision_id)
        ).id == result.decision_id
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('field', ['input_tokens', 'output_tokens'])
async def test_legacy_usage_requires_integer_counts(monkeypatch, field):
    gateway = DecisionGateway()
    gateway.usage = {'input_tokens': 1, 'output_tokens': 2, field: None}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as raised:
            await client.systemone.create(REQUEST)
        assert raised.value.failure.code == 'api.invalid_response'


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
        request: SystemOneRequest = IMAGE_REQUEST
        result = await client.systemone.create(request)
        assert isinstance(result, SystemOneResult)
        assert json.loads(gateway.requests[0].content) == IMAGE_REQUEST
        assert result.data['answers']['region'] == answer
        result.data['answers']['region']['box']['top'] = 0
        verified = await client.verify_response(result.decision_id)
        assert verified.signature_kind == 'gateway'
    assert len(gateway.requests) == 1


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


async def test_legacy_create_warns_at_the_call_site(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.warns(DeprecationWarning, match='system_one'):
            result = await client.systemone.create(REQUEST)
        assert result.decision_id
