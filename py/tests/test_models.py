"""Cloud model queries share the SDK fixtures and skip inference preflight."""

import json
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    InferenceClient,
    list_model_catalog,
    list_models,
    retrieve_model,
    supports_near_model_attestation,
)
from nearai_inference_sdk.cloud_api import connection as cloud_api
from nearai_inference_sdk.cloud_api.connection import CloudApiConnection
from nearai_inference_sdk.transport.verification import FetchResponse

FIXTURES = Path(__file__).resolve().parents[2] / 'test-fixtures'
MODEL_LIST = json.loads((FIXTURES / 'model-list.json').read_text())
CATALOG = json.loads((FIXTURES / 'model-catalog.json').read_text())
ENTRY = CATALOG['models'][0]
MODEL = ENTRY['modelId']
BASE_URL = 'https://gateway.test/v1'


def response(data):
    return FetchResponse(status=200, body=json.dumps(data).encode())


async def test_standalone_and_client_queries_match_without_preflight(monkeypatch):
    send = AsyncMock(
        side_effect=[response(item) for item in [MODEL_LIST, CATALOG, ENTRY] * 2]
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    options = {
        'base_url': BASE_URL + '///',
        'api_key': 'test',
        'headers': {'Api-Key': 'fallback', 'x-tenant': 'example'},
    }
    page = {'limit': 1, 'offset': 0}
    standalone = [
        await list_models(**options),
        await list_model_catalog(**options, **page),
        await retrieve_model(MODEL, **options),
    ]
    assert [
        item.model_dump(by_alias=True, exclude_none=True) for item in standalone
    ] == [
        MODEL_LIST,
        CATALOG,
        ENTRY,
    ]

    async with InferenceClient(**options, e2ee=True) as client:
        assert [
            await client.models.list(),
            await client.models.list_catalog(**page),
            await client.models.retrieve(MODEL),
        ] == standalone

    assert [call.args[0] for call in send.await_args_list] == [
        BASE_URL + '/models',
        BASE_URL + '/model/list?limit=1&offset=0',
        BASE_URL + '/model/example%2Fmodel',
    ] * 2
    for call in send.await_args_list:
        assert call.kwargs['headers'] == {
            'authorization': 'Bearer test',
            'x-tenant': 'example',
        }
        assert not call.kwargs['allow_redirects']


async def test_closed_client_rejects_model_queries_before_dispatch(monkeypatch):
    send = AsyncMock()
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    async with InferenceClient(api_key='test', base_url=BASE_URL) as client:
        models = client.models
    for query in (models.list, models.list_catalog, lambda: models.retrieve(MODEL)):
        with pytest.raises(RuntimeError, match='InferenceClient is closed'):
            await query()
    send.assert_not_awaited()


async def test_custom_transport_preserves_api_key_without_a_configured_key():
    def handle(request):
        assert request.method == 'GET'
        assert request.headers['api-key'] == 'custom'
        assert 'authorization' not in request.headers
        return httpx.Response(200, json=MODEL_LIST)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        models = await list_models(http_client=client, headers={'Api-Key': 'custom'})
        assert models.data[0].id == MODEL
        assert not client.is_closed


async def test_catalog_ignores_unknown_fields_and_preserves_nulls_in_provider_config(
    monkeypatch,
):
    entry = {
        **ENTRY,
        'additional': {'version': 2},
        'cacheReadCostPerToken': None,
        'metadata': {
            **ENTRY['metadata'],
            'extra': True,
            'modelIcon': None,
            'providerConfig': {'region': None},
        },
        'inputCostPerToken': {**ENTRY['inputCostPerToken'], 'extra': True},
    }
    monkeypatch.setattr(
        cloud_api, 'default_fetch', AsyncMock(return_value=response(entry))
    )
    item = await retrieve_model(MODEL)
    assert item.model_dump(by_alias=True, exclude_none=True) == {
        **ENTRY,
        'metadata': {**ENTRY['metadata'], 'providerConfig': {'region': None}},
    }
    assert supports_near_model_attestation(item.metadata)


@pytest.mark.parametrize(
    'model',
    json.loads((FIXTURES / 'cloud-api-inputs.json').read_text())['invalid_path_ids'],
)
async def test_invalid_model_id_never_sends_a_request(monkeypatch, model):
    send = AsyncMock()
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    async with InferenceClient() as client:
        for retrieve in (
            retrieve_model,
            client.models.retrieve,
            client.verify_deployment,
        ):
            with pytest.raises(ApiError) as caught:
                await retrieve(model)
            assert caught.value.failure.code == 'api.invalid_input'
            assert caught.value.failure.details['field'] == 'model'
            assert caught.value.failure.details['reason'] == (
                'unsupported_value' if model else 'missing_model'
            )
    send.assert_not_awaited()


async def test_catalog_requires_full_pricing_while_preflight_reads_only_capabilities(
    monkeypatch,
):
    incomplete = {**ENTRY, 'inputCostPerToken': {'amount': 1000, 'scale': 9}}
    send = AsyncMock(
        side_effect=[
            response({**CATALOG, 'models': [incomplete]}),
            response(incomplete),
            response(
                {
                    **incomplete,
                    'metadata': {
                        **incomplete['metadata'],
                        'AttestationSupported': False,
                    },
                }
            ),
        ]
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    with pytest.raises(ApiError) as page:
        await list_model_catalog()
    assert page.value.failure.code == 'api.invalid_response'
    assert page.value.failure.details['path'] == 'models[0].inputCostPerToken.currency'
    with pytest.raises(ApiError) as entry:
        await retrieve_model(MODEL)
    assert entry.value.failure.code == 'api.invalid_response'
    assert entry.value.failure.details['path'] == 'inputCostPerToken.currency'
    capabilities = await CloudApiConnection()._model_attestation_capabilities(MODEL)
    assert supports_near_model_attestation(capabilities)


async def test_model_string_arrays_reject_null_entries_at_their_wire_paths(monkeypatch):
    item = MODEL_LIST['data'][0]
    features = {**item, 'supported_features': ['tools', None]}
    architecture = {**item['architecture'], 'inputModalities': [None]}
    entry = {**ENTRY, 'metadata': {**ENTRY['metadata'], 'aliases': [None]}}
    send = AsyncMock(
        side_effect=[
            response({**MODEL_LIST, 'data': [features]}),
            response({**MODEL_LIST, 'data': [{**item, 'architecture': architecture}]}),
            response({**CATALOG, 'models': [entry]}),
        ]
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    for query, path in [
        (list_models, 'data[0].supported_features[1]'),
        (list_models, 'data[0].architecture.inputModalities[0]'),
        (list_model_catalog, 'models[0].metadata.aliases[0]'),
    ]:
        with pytest.raises(ApiError) as caught:
            await query()
        assert caught.value.failure.code == 'api.invalid_response'
        assert caught.value.failure.details['path'] == path


async def test_empty_model_ids_report_their_response_position(monkeypatch):
    item = MODEL_LIST['data'][0]
    entry = {**ENTRY, 'modelId': ''}
    send = AsyncMock(
        side_effect=[
            response({**MODEL_LIST, 'data': [item, {**item, 'id': ''}]}),
            response(entry),
        ]
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    for query, path in [
        (list_models, 'data[1].id'),
        (lambda: retrieve_model(MODEL), 'modelId'),
    ]:
        with pytest.raises(ApiError) as caught:
            await query()
        assert caught.value.failure.code == 'api.invalid_response'
        assert caught.value.failure.details['path'] == path


async def test_public_retrieval_does_not_replace_authenticated_preflight(monkeypatch):
    from .support.gateway import Gateway

    gateway = Gateway()
    gateway.install(monkeypatch)
    entry = {**ENTRY, 'metadata': {**ENTRY['metadata'], 'attestationSupported': False}}
    async with gateway.client(e2ee=False) as client:
        with monkeypatch.context() as catalog:
            catalog.setattr(
                cloud_api, 'default_fetch', AsyncMock(return_value=response(entry))
            )
            assert not (
                await client.models.retrieve(MODEL)
            ).metadata.attestation_supported
        assert gateway.gateway_requests == 0
        verified = await client.verify_deployment(MODEL)
        assert len(verified.models) == 1
        assert gateway.model_requests == [MODEL]
