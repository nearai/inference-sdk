"""Retries belong to individual Cloud API requests, not a whole verification."""

import asyncio
import json
import ssl
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    InferenceClient,
    fetch_completion_signature,
    fetch_gateway_attestation,
    fetch_model_attestations,
    list_models,
)
from nearai_inference_sdk.cloud_api import connection as cloud_api
from nearai_inference_sdk.transport.verification import FetchResponse

from .support.attestation import cloud_attestation
from .support.paths import SHARED_FIXTURES

INPUTS = json.loads((SHARED_FIXTURES / 'cloud-api-inputs.json').read_text())


@pytest.mark.parametrize('use_client', [False, True])
async def test_models_retry_after_and_disconnect(monkeypatch, use_client):
    sleep = AsyncMock()
    monkeypatch.setattr(asyncio, 'sleep', sleep)
    send = AsyncMock(
        side_effect=[
            FetchResponse(status=503, headers={'retry-after': '2'}, body=b''),
            ConnectionResetError(),
            FetchResponse(status=200, body=b'{"object":"list","data":[]}'),
        ]
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    if use_client:
        async with InferenceClient(max_retries=2) as client:
            result = await client.models.list()
    else:
        result = await list_models(max_retries=2)
    assert result.data == []
    assert send.await_count == 3
    first, second = sleep.await_args_list
    assert first.args == (2,)
    assert 0.75 <= second.args[0] <= 1


async def test_closing_client_prevents_model_retry(monkeypatch):
    client = InferenceClient(max_retries=1)

    async def unavailable(*args, **kwargs):
        await client.aclose()
        return FetchResponse(status=503, body=b'', headers={'retry-after': '0'})

    send = AsyncMock(side_effect=unavailable)
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    with pytest.raises(RuntimeError, match='InferenceClient is closed'):
        await client.models.list()
    send.assert_awaited_once()


async def test_gateway_retries_bind_only_the_successful_tls_peer(monkeypatch):
    nonces = []

    async def send(url, *, headers, _capture_peer_spki, **kwargs):
        assert headers == {'x-tenant': 'example'}
        assert _capture_peer_spki
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        nonces.append(nonce)
        if len(nonces) == 1:
            return FetchResponse(
                status=503,
                body=b'',
                headers={'retry-after': '0'},
                peer_spki_fingerprint='11' * 32,
            )
        report = cloud_attestation(nonce, report_data='44' * 64)
        return FetchResponse(
            status=200,
            body=json.dumps({'gateway_attestation': report}).encode(),
            peer_spki_fingerprint='22' * 32,
        )

    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    result = await fetch_gateway_attestation(
        headers={
            'Authorization': 'Bearer test',
            'Api-Key': 'test',
            'X-Api-Key': 'test',
            'X-Tenant': 'example',
        },
        max_retries=1,
    )
    assert nonces == [result.client_binding.nonce] * 2
    assert result.client_binding.spki_fingerprint == '22' * 32
    assert result.attestation.spki_fingerprint == '33' * 32


@pytest.mark.parametrize('max_retries', [None, 2])
async def test_signature_retries_preserve_credentials_and_the_original_id(
    monkeypatch, max_retries
):
    send = AsyncMock(
        return_value=FetchResponse(status=404, body=b'', headers={'retry-after': '0'})
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    options = {} if max_retries is None else {'max_retries': max_retries}
    with pytest.raises(ApiError) as error:
        await fetch_completion_signature(
            'test/1', api_key='test', signing_algo='ed25519', **options
        )
    assert error.value.failure.code == 'api.http_status'
    assert error.value.retryable
    assert error.value.failure.details == {
        'resource': 'completion_signature',
        'status': 404,
    }
    assert send.await_count == 1 + (max_retries or 0)
    for call in send.await_args_list:
        assert call.args[0].endswith('/signature/test%2F1?signing_algo=ed25519')
        assert call.kwargs['headers']['authorization'] == 'Bearer test'


@pytest.mark.parametrize('case', INPUTS['gateway_retry'])
async def test_gateway_retry_decision(monkeypatch, case):
    send = AsyncMock(
        return_value=FetchResponse(
            status=case['status'], body=b'', headers=case['headers']
        )
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    with pytest.raises(ApiError) as caught:
        await fetch_gateway_attestation(max_retries=1)
    assert caught.value.retryable is case['retryable']
    assert caught.value.failure.code == 'api.http_status'
    assert caught.value.failure.details == {
        'resource': 'gateway_attestation',
        'status': case['status'],
    }
    urls = [call.args[0] for call in send.await_args_list]
    nonce = parse_qs(urlsplit(urls[0]).query)['nonce'][0]
    assert len(nonce) == 64 and nonce == bytes.fromhex(nonce).hex()
    assert urls == [urls[0]] * case['sends']


@pytest.mark.parametrize(
    ('payload', 'code'),
    [
        (b'{', 'api.invalid_json'),
        (b'{"model_attestations":[],"extra":NaN}', 'api.invalid_json'),
        (b'\xef\xbb\xbf{"model_attestations":false}', 'api.invalid_response'),
        (b'{"extra":"\xff"}', 'api.invalid_json'),
        (b'{"model_attestations":false}', 'api.invalid_response'),
        (
            json.dumps({'model_attestations': [cloud_attestation('00' * 32)]}).encode(),
            'api.nonce_mismatch',
        ),
    ],
)
async def test_model_reports_do_not_retry_invalid_evidence(monkeypatch, payload, code):
    send = AsyncMock(return_value=FetchResponse(status=200, body=payload))
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    with pytest.raises(ApiError) as caught:
        await fetch_model_attestations('example/model', max_retries=2)
    assert caught.value.failure.code == code
    if code == 'api.invalid_json':
        assert caught.value.failure.details == {'resource': 'model_attestation'}
    send.assert_awaited_once()


async def test_borrowed_transport_retries_body_failure_but_not_tls_failure(monkeypatch):
    class Interrupted(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{'
            raise httpx.ReadError('interrupted')

    sleep = AsyncMock()
    monkeypatch.setattr(asyncio, 'sleep', sleep)
    failure = httpx.ConnectError('TLS failed')
    failure.__cause__ = ssl.SSLError()
    send = AsyncMock(
        side_effect=[
            httpx.Response(200, stream=Interrupted()),
            httpx.Response(200, json={'object': 'list', 'data': []}),
            failure,
        ]
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(send)) as client:
        assert (await list_models(http_client=client, max_retries=1)).data == []
        with pytest.raises(ApiError) as caught:
            await list_models(http_client=client, max_retries=1)
        assert caught.value.failure.code == 'api.transport_failed'
        assert isinstance(caught.value.cause, httpx.ConnectError)
        assert not client.is_closed
    sleep.assert_awaited_once()
    assert send.await_count == 3


@pytest.mark.parametrize(
    'headers',
    [{'bad name': 'test'}, {'x-tenant': 'invalid\nvalue'}],
)
async def test_invalid_cloud_headers_fail_before_dispatch(monkeypatch, headers):
    send = AsyncMock()
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    with pytest.raises(ApiError) as caught:
        await list_models(headers=headers, max_retries=1)
    assert caught.value.failure.code == 'api.invalid_input'
    assert caught.value.failure.details['field'] == 'headers'
    send.assert_not_awaited()


async def test_interrupted_body_preserves_the_last_transport_error(monkeypatch):
    import aiohttp

    failure = aiohttp.ClientPayloadError('interrupted body')
    send = AsyncMock(side_effect=[ConnectionResetError(), failure])
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    monkeypatch.setattr(asyncio, 'sleep', AsyncMock())
    with pytest.raises(ApiError) as caught:
        await list_models(max_retries=1)
    assert caught.value.failure.code == 'api.transport_failed'
    assert caught.value.failure.details == {
        'resource': 'model_metadata',
        'reason': 'response_body',
    }
    assert isinstance(caught.value.cause, aiohttp.ClientPayloadError)
    assert send.await_count == 2
