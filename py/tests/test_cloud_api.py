from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from nearai_inference_sdk import (
    ApiError,
    AttestationClient,
    CompletionSignature,
    CompletionSignatureReference,
    DirectAttestationClient,
    DirectInferenceClient,
    InferenceClient,
    MeasuredDeployment,
    ModelCatalogEntry,
    ModelMetadata,
    OhttpAttestation,
    RuntimeMeasurements,
    SigningIdentity,
    VerifiedModelAttestation,
    find_model_attestations_for_signature,
)
from nearai_inference_sdk.core import cloud_api
from nearai_inference_sdk.utils.fetch import FetchResponse

from .support.attestation import (
    SIGNING_ADDRESS,
    cloud_attestation,
    create_model_attestation,
)

API_KEY = 'test'
BASE_URL = 'https://cloud.example/v1'
OHTTP_WIRE_ATTESTATION = {
    'signing_algo': 'ed25519',
    'signing_key': '55' * 32,
    'key_config': '010020' + '33' * 32 + '000400010001',
    'signature': '66' * 64,
}


CloudApiResponder = Callable[[str, Mapping[str, str]], Awaitable[FetchResponse]]


def cloud_client() -> AttestationClient:
    return AttestationClient(API_KEY, base_url=BASE_URL)


async def test_list_and_retrieve_models_without_preflight():
    fixtures = Path(__file__).resolve().parents[2] / 'test-fixtures'
    models = json.loads((fixtures / 'model-list.json').read_bytes())
    catalog = json.loads((fixtures / 'model-catalog.json').read_bytes())

    async def handle(request):
        assert request.headers['Authorization'] == 'Bearer test'
        if request.path == '/v1/models':
            return web.json_response(models)
        if request.path == '/v1/model/list':
            assert dict(request.query) == {'limit': '1', 'offset': '0'}
            return web.json_response(catalog)
        assert request.raw_path == '/v1/model/example%2Fmodel'
        return web.json_response(catalog['models'][0])

    app = web.Application()
    app.router.add_get('/v1/models', handle)
    app.router.add_get('/v1/model/list', handle)
    app.router.add_get('/v1/model/{model}', handle)
    async with (
        TestServer(app) as server,
        InferenceClient(
            'test', base_url=str(server.make_url('/v1')), e2ee=True
        ) as client,
    ):
        result = await client.models.list()
        assert result.model_dump(by_alias=True, exclude_none=True) == models
        page = await client.models.list_catalog(limit=1, offset=0)
        assert page.model_dump(by_alias=True, exclude_none=True) == catalog
        entry = await client.models.retrieve(result.data[0].id)
        assert isinstance(entry, ModelCatalogEntry)
        assert entry == page.models[0]


@pytest.mark.parametrize('model', ['', '.', '..'])
async def test_retrieve_rejects_invalid_model_before_request(monkeypatch, model):
    fetch = AsyncMock()
    monkeypatch.setattr(cloud_api, 'default_fetch', fetch)
    async with InferenceClient(base_url=BASE_URL) as client:
        with pytest.raises(ApiError) as exc:
            await client.models.retrieve(model)
        assert exc.value.failure.code == 'api.invalid_input'
        assert exc.value.failure.details['field'] == 'model'
        fetch.assert_not_awaited()


async def test_model_endpoints_reject_closed_client_before_request(monkeypatch):
    fetch = AsyncMock(
        return_value=FetchResponse(status=200, body=b'{"object":"list","data":[]}')
    )
    monkeypatch.setattr(cloud_api, 'default_fetch', fetch)
    client = InferenceClient(base_url=BASE_URL)
    models = client.models
    await client.aclose()

    for query in (
        models.list,
        models.list_catalog,
        lambda: models.retrieve('example/model'),
    ):
        with pytest.raises(RuntimeError, match='InferenceClient is closed'):
            await query()
    fetch.assert_not_awaited()


async def test_model_endpoints_reject_empty_model_ids():
    fixtures = Path(__file__).resolve().parents[2] / 'test-fixtures'
    models = json.loads((fixtures / 'model-list.json').read_bytes())
    catalog = json.loads((fixtures / 'model-catalog.json').read_bytes())
    models['data'][0]['id'] = ''
    catalog['models'][0]['modelId'] = ''

    async def handle(request):
        if request.path == '/v1/model/example/model':
            return web.json_response(catalog['models'][0])
        return web.json_response(models if request.path == '/v1/models' else catalog)

    app = web.Application()
    app.router.add_get('/v1/models', handle)
    app.router.add_get('/v1/model/list', handle)
    app.router.add_get('/v1/model/{model}', handle)
    async with (
        TestServer(app) as server,
        InferenceClient('test', base_url=str(server.make_url('/v1'))) as client,
    ):
        for fetch in (
            client.models.list,
            client.models.list_catalog,
            lambda: client.models.retrieve('example/model'),
        ):
            with pytest.raises(ApiError) as exc:
                await fetch()
            assert exc.value.failure.code == 'api.invalid_response'


async def test_default_client_rejects_evidence_redirects():
    async def redirect(_request):
        raise web.HTTPFound('/redirected')

    app = web.Application()
    app.router.add_get('/model/model', redirect)
    async with TestServer(app) as server:
        client = AttestationClient(base_url=str(server.make_url('/')))
        with pytest.raises(ApiError) as raised:
            await client.fetch_model_metadata('model')
        assert raised.value.failure.details['status'] == 302


@pytest.mark.parametrize('include_spki_fingerprint', [False, True])
async def test_gateway_bootstrap_keeps_its_own_peer_capturing_transport(
    monkeypatch, include_spki_fingerprint
):
    async def bootstrap_fetch(url, *, headers, _capture_peer_spki, allow_redirects):
        assert not allow_redirects
        assert _capture_peer_spki is include_spki_fingerprint
        assert 'authorization' not in headers
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        fingerprint = '33' * 32 if include_spki_fingerprint else None
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        nonce,
                        report_data='44' * 64,
                        tls_cert_fingerprint=fingerprint,
                    )
                }
            ).encode(),
            peer_spki_fingerprint=fingerprint,
        )

    async def unexpected_api_request(request):
        raise AssertionError('Gateway bootstrap must not use the ordinary API client')

    monkeypatch.setattr(cloud_api, 'default_fetch', bootstrap_fetch)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(unexpected_api_request)
    ) as http_client:
        client = AttestationClient(API_KEY, base_url=BASE_URL, http_client=http_client)
        fetched = await client.fetch_gateway_attestation(
            include_spki_fingerprint=include_spki_fingerprint
        )
        assert fetched.client_binding.spki_fingerprint == (
            '33' * 32 if include_spki_fingerprint else None
        )
        assert not http_client.is_closed


async def test_borrowed_http_client_does_not_follow_evidence_redirects():
    requested_urls = []

    async def redirect(request):
        requested_urls.append(str(request.url))
        return httpx.Response(
            302, headers={'Location': 'https://other.example/v1/signature/completion'}
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(redirect), follow_redirects=True
    ) as http_client:
        client = AttestationClient(
            api_key=API_KEY, base_url=BASE_URL, http_client=http_client
        )
        with pytest.raises(ApiError) as rejected:
            await client.fetch_completion_signature('completion')
        assert rejected.value.failure.code == 'api.http_status'
        assert rejected.value.failure.details['status'] == 302
        assert not http_client.is_closed

    assert requested_urls == [BASE_URL + '/signature/completion']


@pytest.mark.parametrize('supported', [True, False, 'true'])
async def test_model_metadata_decodes_capabilities_at_the_http_boundary(
    monkeypatch, supported
):
    async def fetch(url, **kwargs):
        assert '/model/org%2Fmodel%20name' in url
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'metadata': {
                        'providerType': 'vllm',
                        'attestationSupported': supported,
                    },
                }
            ).encode(),
        )

    monkeypatch.setattr(cloud_api, 'default_fetch', fetch)
    client = cloud_client()
    if isinstance(supported, str):
        with pytest.raises(ApiError) as raised:
            await client.fetch_model_metadata('org/model name')
        assert raised.value.failure.code == 'api.invalid_response'
    else:
        metadata = await client.fetch_model_metadata('org/model name')
        assert metadata.provider_type == 'vllm'
        assert metadata.attestation_supported is supported


@pytest.mark.parametrize(
    ('base_url'),
    (
        pytest.param('not a URL', id='malformed'),
        pytest.param('/v1', id='relative'),
        pytest.param('ftp://cloud.example/v1', id='non-http'),
        pytest.param(BASE_URL + '?tenant=example', id='query'),
        pytest.param(BASE_URL + '#section', id='fragment'),
        pytest.param(BASE_URL + '?', id='empty-query'),
        pytest.param(BASE_URL + '#', id='empty-fragment'),
    ),
)
@pytest.mark.parametrize(
    'client_type',
    [
        AttestationClient,
        DirectAttestationClient,
        InferenceClient,
        DirectInferenceClient,
    ],
)
def test_client_rejects_invalid_base_urls_at_construction(base_url, client_type):
    with pytest.raises(ApiError) as raised:
        client_type(base_url=base_url)

    assert raised.value.failure.code == 'api.invalid_input'
    assert raised.value.failure.details == {
        'field': 'base_url',
        'reason': 'invalid_url',
        'expected': 'an absolute HTTP(S) URL without a query or fragment',
    }
    assert raised.value.retryable is False


async def test_client_rejects_an_invalid_api_key_before_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests = 0

    async def fake_fetch(*_: object, **__: object) -> FetchResponse:
        nonlocal requests
        requests += 1
        raise AssertionError('invalid helper input must not make a request')

    monkeypatch.setattr(cloud_api, 'default_fetch', fake_fetch)
    client = AttestationClient('invalid\nheader', base_url=BASE_URL)

    with pytest.raises(ApiError) as raised:
        await client.fetch_completion_signature('completion-id')

    assert raised.value.failure.code == 'api.invalid_input'
    assert raised.value.failure.details == {
        'field': 'api_key',
        'reason': 'invalid_header_value',
        'expected': 'an HTTP header value',
    }
    assert requests == 0


@pytest.mark.parametrize('api_key', [None, API_KEY])
async def test_client_uses_custom_headers_and_prefers_an_explicit_api_key(
    monkeypatch: pytest.MonkeyPatch,
    api_key: str | None,
) -> None:
    async def fake_fetch(_: str, headers: Mapping[str, str]) -> FetchResponse:
        assert headers['authorization'] == (
            'Bearer test' if api_key is not None else 'Bearer aggregator-token'
        )
        assert headers['x-tenant'] == 'example'
        return completion_signature_response(
            signing_algo='ecdsa', kind='gateway', signing_address=SIGNING_ADDRESS
        )

    use_fake_cloud_api_fetch(monkeypatch, fake_fetch)
    client = AttestationClient(
        api_key,
        base_url=BASE_URL,
        headers={'Authorization': 'Bearer aggregator-token', 'X-Tenant': 'example'},
    )

    signature = await client.fetch_completion_signature('completion-id')

    assert signature.kind == 'gateway'


def use_fake_cloud_api_fetch(
    monkeypatch: pytest.MonkeyPatch,
    responder: CloudApiResponder,
) -> None:
    async def fake_default_fetch(
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        **_: object,
    ) -> FetchResponse:
        assert headers is not None
        return await responder(url, headers)

    monkeypatch.setattr(cloud_api, 'default_fetch', fake_default_fetch)


@pytest.mark.parametrize('api_key', [None, API_KEY])
@pytest.mark.parametrize('custom_headers', [False, True])
@pytest.mark.parametrize('direct', [False, True])
async def test_gateway_and_direct_reports_omit_authentication_but_model_reports_retain_it(
    monkeypatch, api_key, custom_headers, direct
):
    from nearai_inference_sdk import DirectAttestationClient

    requests = []

    async def fetch(url, *, headers, **kwargs):
        requests.append((url, headers))
        if '/signature/' in url:
            return completion_signature_response(
                signing_algo='ecdsa',
                kind='provider_tee',
                signing_address=SIGNING_ADDRESS,
            )
        query = parse_qs(urlsplit(url).query)
        if direct or 'model' not in query:
            assert all(
                name not in headers
                for name in ('authorization', 'api-key', 'x-api-key')
            )
        else:
            assert headers.get('authorization') == (
                'Bearer test'
                if api_key
                else 'Bearer custom'
                if custom_headers
                else None
            )
        report = cloud_attestation(
            query['nonce'][0],
            report_data='00' * 64,
            tls_cert_fingerprint=None,
        )
        if direct:
            report['model_name'] = 'test'
            payload = {**report, 'all_attestations': [report]}
        elif 'model' in query:
            payload = {'model_attestations': [report]}
        else:
            payload = {'gateway_attestation': report}
        return FetchResponse(status=200, body=json.dumps(payload).encode())

    monkeypatch.setattr(cloud_api, 'default_fetch', fetch)
    headers = (
        {
            'Authorization': 'Bearer custom',
            'Api-Key': 'api-key',
            'X-API-Key': 'x-api-key',
            'X-Tenant': 'tenant',
        }
        if custom_headers
        else None
    )
    if direct:
        client = DirectAttestationClient(BASE_URL, api_key=api_key, headers=headers)
        await client.fetch_model_attestations()
    else:
        client = AttestationClient(api_key, base_url=BASE_URL, headers=headers)
        await client.fetch_gateway_attestation(include_spki_fingerprint=False)
        await client.fetch_model_attestations('test')
    await client.fetch_completion_signature('test')
    assert requests[-1][1].get('authorization') == (
        'Bearer test' if api_key else 'Bearer custom' if custom_headers else None
    )
    assert all(
        headers.get('x-tenant') == ('tenant' if custom_headers else None)
        for _, headers in requests
    )


@pytest.mark.parametrize('api_key', [None, 'other-org-key', 'allowed-org-key'])
async def test_unlisted_model_report_uses_configured_organization_key(
    monkeypatch, api_key
):
    async def fetch(url, *, headers, **kwargs):
        query = parse_qs(urlsplit(url).query)
        report = cloud_attestation(
            query['nonce'][0], report_data='00' * 64, tls_cert_fingerprint=None
        )
        if 'model' not in query:
            assert 'authorization' not in headers
            payload = {'gateway_attestation': report}
        else:
            assert query['model'] == ['unlisted-model']
            if headers.get('authorization') != 'Bearer allowed-org-key':
                return FetchResponse(status=400, body=b'{"error":"Unknown model"}')
            payload = {'model_attestations': [report]}
        return FetchResponse(status=200, body=json.dumps(payload).encode())

    monkeypatch.setattr(cloud_api, 'default_fetch', fetch)
    client = AttestationClient(api_key, base_url=BASE_URL)
    await client.fetch_gateway_attestation(include_spki_fingerprint=False)
    if api_key == 'allowed-org-key':
        assert (
            len((await client.fetch_model_attestations('unlisted-model')).attestations)
            == 1
        )
    else:
        with pytest.raises(ApiError) as raised:
            await client.fetch_model_attestations('unlisted-model')
        assert raised.value.failure.code == 'api.http_status'
        assert raised.value.failure.details['status'] == 400


def model_signature() -> CompletionSignature:
    return CompletionSignature(
        kind='provider_tee',
        signed_text='canonical-model:request:response',
        signature='00',
        signer=SigningIdentity(signing_algo='ecdsa', signing_address=SIGNING_ADDRESS),
    )


def verified_model_attestation_for_signer(
    signer: SigningIdentity,
) -> VerifiedModelAttestation:
    return VerifiedModelAttestation(
        report=create_model_attestation(signer=signer),
        signer=signer,
        tcb_status='UpToDate',
        advisory_ids=(),
        deployment=MeasuredDeployment(
            app_compose='{}',
            runtime_measurements=RuntimeMeasurements(),
        ),
        deployment_provenance='not_checked',
        gpu_evidence='not_provided',
    )


def completion_signature_response(
    *,
    signing_algo: str,
    kind: str,
    signing_address: str,
) -> FetchResponse:
    return FetchResponse(
        status=200,
        body=json.dumps(
            {
                'text': f'{kind}:request:response',
                'signature': 'aa',
                'signing_address': signing_address,
                'signing_algo': signing_algo,
                'signature_kind': kind,
            }
        ).encode(),
    )


async def test_model_helper_requests_fresh_evidence_and_preserves_report_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, str]]] = []

    async def fake_fetch(url: str, headers: Mapping[str, str]) -> FetchResponse:
        calls.append((url, dict(headers)))
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        first = cloud_attestation(
            nonce, report_data='44' * 64, signing_public_key='55' * 65
        )
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'model_attestations': [
                        first,
                        cloud_attestation(
                            nonce, signing_address='33' * 20, report_data='44' * 64
                        ),
                        first,
                    ]
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, fake_fetch)
    client = cloud_client()
    first = await client.fetch_model_attestations(
        'canonical-model', signing_algo='ecdsa', signing_address=SIGNING_ADDRESS
    )
    second = await client.fetch_model_attestations(
        'canonical-model', signing_algo='ecdsa', signing_address=SIGNING_ADDRESS
    )
    assert first.client_binding.nonce != second.client_binding.nonce
    assert len(calls) == 2
    for fetched, (url, headers) in zip((first, second), calls, strict=True):
        assert tuple(
            attestation.signer.signing_address for attestation in fetched.attestations
        ) == (SIGNING_ADDRESS, '33' * 20, SIGNING_ADDRESS)
        assert fetched.attestations[0] == fetched.attestations[2]
        assert fetched.attestations[0].signing_public_key == '55' * 65
        assert fetched.attestations[1].signing_public_key is None
        assert all(
            attestation.nonce == fetched.client_binding.nonce
            for attestation in fetched.attestations
        )
        query = parse_qs(urlsplit(url).query)
        assert url.startswith(f'{BASE_URL}/attestation/report?')
        assert query['model'] == ['canonical-model']
        assert query['provider'] == ['near']
        assert query['nonce'] == [fetched.client_binding.nonce]
        assert query['include_tls_fingerprint'] == ['false']
        assert query['signing_algo'] == ['ecdsa']
        assert query['signing_address'] == [SIGNING_ADDRESS]
        assert headers['authorization'] == 'Bearer test'
        assert headers['x-no-aliasing'] == 'true'


def test_model_selection_matches_equivalent_hex_signer_formats() -> None:
    verified = verified_model_attestation_for_signer(
        SigningIdentity(
            signing_algo='ecdsa',
            signing_address=f'0X{SIGNING_ADDRESS.removeprefix("0x").upper()}',
        )
    )
    (selected,) = find_model_attestations_for_signature([verified], model_signature())

    assert selected is verified
    assert selected.signer.signing_address.startswith('0X')


async def test_model_helper_decodes_serialized_tcb_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_fetch(url: str, _: Mapping[str, str]) -> FetchResponse:
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'model_attestations': [
                        cloud_attestation(
                            nonce,
                            info={
                                'tcb_info': json.dumps(
                                    {'app_compose': '{"services": {}}'}
                                )
                            },
                        )
                    ]
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, fake_fetch)

    fetched = await cloud_client().fetch_model_attestations('canonical-model')

    assert tuple(attestation.app_compose for attestation in fetched.attestations) == (
        '{"services": {}}',
    )


@pytest.mark.parametrize('signing_algo', [None, 'ecdsa'])
async def test_gateway_helper_requests_spki_fingerprint_evidence(
    monkeypatch: pytest.MonkeyPatch,
    signing_algo: str | None,
) -> None:
    seen_url = ''
    capture_peer_spki: object | None = None

    async def fake_gateway_fetch(
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        **options: object,
    ) -> FetchResponse:
        nonlocal capture_peer_spki, seen_url
        assert headers is not None
        seen_url = url
        capture_peer_spki = options.get('_capture_peer_spki')
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        returned_algo = signing_algo or 'ed25519'
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        nonce,
                        signing_algo=returned_algo,
                        signing_address=(
                            SIGNING_ADDRESS if returned_algo == 'ecdsa' else '55' * 32
                        ),
                        report_data='00' * 64,
                    )
                }
            ).encode(),
            peer_spki_fingerprint='33' * 32,
        )

    monkeypatch.setattr(cloud_api, 'default_fetch', fake_gateway_fetch)
    fetched = await cloud_client().fetch_gateway_attestation(
        signing_algo=signing_algo,
    )

    assert fetched.attestation.nonce == fetched.client_binding.nonce
    assert fetched.client_binding.spki_fingerprint == '33' * 32
    assert capture_peer_spki is True
    query = parse_qs(urlsplit(seen_url).query)
    assert urlsplit(seen_url).geturl().startswith(f'{BASE_URL}/attestation/report?')
    assert query['include_tls_fingerprint'] == ['true']
    if signing_algo is None:
        assert 'signing_algo' not in query
    else:
        assert query['signing_algo'] == [signing_algo]


async def test_gateway_helper_uses_signer_nonce_evidence_without_spki_fingerprint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_url = ''
    capture_peer_spki: object | None = None

    async def fake_gateway_fetch(
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        **options: object,
    ) -> FetchResponse:
        nonlocal capture_peer_spki, seen_url
        assert headers is not None
        seen_url = url
        capture_peer_spki = options.get('_capture_peer_spki')
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        nonce,
                        signing_algo='ed25519',
                        signing_address='55' * 32,
                        tls_cert_fingerprint=None,
                        report_data='00' * 64,
                    )
                }
            ).encode(),
        )

    monkeypatch.setattr(cloud_api, 'default_fetch', fake_gateway_fetch)
    fetched = await cloud_client().fetch_gateway_attestation(
        include_spki_fingerprint=False,
    )

    assert fetched.attestation.spki_fingerprint is None
    assert capture_peer_spki is False
    assert parse_qs(urlsplit(seen_url).query)['include_tls_fingerprint'] == ['false']


async def test_gateway_helper_rejects_a_mismatched_nonce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def wrong_nonce(_: str, __: Mapping[str, str]) -> FetchResponse:
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        '44' * 32,
                        signing_algo='ed25519',
                        signing_address='55' * 32,
                        report_data='00' * 64,
                    )
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, wrong_nonce)

    with pytest.raises(ApiError) as raised:
        await cloud_client().fetch_gateway_attestation()

    assert raised.value.failure.code == 'api.nonce_mismatch'
    assert raised.value.failure.details == {'resource': 'gateway_attestation'}


@pytest.mark.parametrize(
    'metadata',
    [{}, {'ohttp_attestation': None}, {'ohttp_attestation': OHTTP_WIRE_ATTESTATION}],
)
async def test_gateway_helper_maps_optional_envelope_ohttp_attestation(
    monkeypatch: pytest.MonkeyPatch, metadata: dict[str, object]
) -> None:
    async def response(url: str, _: Mapping[str, str]) -> FetchResponse:
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        nonce,
                        report_data='00' * 64,
                    ),
                    **metadata,
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, response)
    fetched = await cloud_client().fetch_gateway_attestation()

    assert fetched.attestation.ohttp_attestation == (
        OhttpAttestation(**OHTTP_WIRE_ATTESTATION)
        if metadata.get('ohttp_attestation') is not None
        else None
    )


@pytest.mark.parametrize(
    ('field', 'value'),
    [
        ('signing_algo', 'ecdsa'),
        ('signing_key', 'ab'),
        ('signing_key', 'not-hex'),
        ('key_config', None),
        ('key_config', 'not-hex'),
        ('key_config', ''),
        ('signature', '00'),
        ('signature', None),
        ('signature', ...),
    ],
)
async def test_gateway_helper_rejects_malformed_ohttp_attestation_as_api_error(
    monkeypatch: pytest.MonkeyPatch, field: str, value: object
) -> None:
    proof = {**OHTTP_WIRE_ATTESTATION, field: value}
    if value is ...:
        proof.pop(field)

    async def response(url: str, _: Mapping[str, str]) -> FetchResponse:
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        nonce,
                        report_data='00' * 64,
                    ),
                    'ohttp_attestation': proof,
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, response)
    with pytest.raises(ApiError) as raised:
        await cloud_client().fetch_gateway_attestation()

    assert raised.value.failure.code == 'api.invalid_response'
    assert raised.value.failure.details['path'] == f'ohttp_attestation.{field}'
    assert raised.value.retryable is False


async def test_gateway_helper_requires_tls_fingerprint_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_gateway_fetch(
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        **_: object,
    ) -> FetchResponse:
        assert headers is not None
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        nonce,
                        signing_algo='ed25519',
                        signing_address='55' * 32,
                        tls_cert_fingerprint=None,
                        report_data='00' * 64,
                    )
                }
            ).encode(),
        )

    monkeypatch.setattr(cloud_api, 'default_fetch', fake_gateway_fetch)

    with pytest.raises(ApiError) as malformed:
        await cloud_client().fetch_gateway_attestation()

    assert malformed.value.failure.code == 'api.invalid_response'
    assert malformed.value.failure.details == {
        'path': 'gateway_attestation.tls_cert_fingerprint',
        'expected': 'present',
        'actual': 'missing',
    }


async def test_gateway_helper_rejects_spki_fingerprint_when_not_requested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_gateway_fetch(
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        **_: object,
    ) -> FetchResponse:
        assert headers is not None
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'gateway_attestation': cloud_attestation(
                        nonce,
                        signing_algo='ed25519',
                        signing_address='55' * 32,
                        report_data='00' * 64,
                    )
                }
            ).encode(),
        )

    monkeypatch.setattr(cloud_api, 'default_fetch', fake_gateway_fetch)

    with pytest.raises(ApiError) as malformed:
        await cloud_client().fetch_gateway_attestation(
            include_spki_fingerprint=False,
        )

    assert malformed.value.failure.code == 'api.invalid_response'
    assert malformed.value.failure.details == {
        'path': 'gateway_attestation.tls_cert_fingerprint',
        'expected': 'missing',
        'actual': 'present',
    }


async def test_fetch_completion_signature_maps_unavailable_response_to_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def unavailable(_: str, __: Mapping[str, str]) -> FetchResponse:
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'error_code': 'STREAM_DISCONNECTED',
                    'message': 'Verification not available due to disconnection.',
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, unavailable)

    with pytest.raises(ApiError) as unavailable_error:
        await cloud_client().fetch_completion_signature('completion-id')
    assert (
        unavailable_error.value.failure.code == 'api.completion_signature_unavailable'
    )
    assert unavailable_error.value.failure.details == {
        'providerErrorCode': 'STREAM_DISCONNECTED',
        'providerMessage': 'Verification not available due to disconnection.',
    }
    assert unavailable_error.value.retryable is False


async def test_fetch_completion_signature_marks_not_found_as_retryable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[tuple[str, Mapping[str, str]]] = []

    async def not_found(url: str, headers: Mapping[str, str]) -> FetchResponse:
        requests.append((url, headers))
        return FetchResponse(status=404, body=b'not found')

    use_fake_cloud_api_fetch(monkeypatch, not_found)

    with pytest.raises(ApiError) as not_found_error:
        await cloud_client().fetch_completion_signature('completion-id')

    assert not_found_error.value.failure.code == 'api.http_status'
    assert not_found_error.value.failure.details == {
        'resource': 'completion_signature',
        'status': 404,
    }
    assert not_found_error.value.retryable is True
    assert len(requests) == 1
    assert urlsplit(requests[0][0]).path == '/v1/signature/completion-id'
    assert requests[0][1]['authorization'] == 'Bearer test'


@pytest.mark.parametrize(
    ('signing_algo', 'kind', 'signing_address'),
    [
        ('ecdsa', 'provider_tee', SIGNING_ADDRESS),
        ('ed25519', 'gateway', '55' * 32),
    ],
)
async def test_fetch_completion_signature_returns_found_signature(
    monkeypatch: pytest.MonkeyPatch,
    signing_algo: str,
    kind: str,
    signing_address: str,
) -> None:
    seen_url = ''

    async def found(url: str, headers: Mapping[str, str]) -> FetchResponse:
        nonlocal seen_url
        assert headers['authorization'] == 'Bearer test'
        seen_url = url
        return completion_signature_response(
            signing_algo=signing_algo,
            kind=kind,
            signing_address=signing_address,
        )

    use_fake_cloud_api_fetch(monkeypatch, found)

    signature = await cloud_client().fetch_completion_signature(
        'completion-id',
        signing_algo=signing_algo,
    )

    assert signature.kind == kind
    assert signature.signer == SigningIdentity(
        signing_algo=signing_algo,
        signing_address=signing_address,
    )
    assert urlsplit(seen_url).path == '/v1/signature/completion-id'
    assert parse_qs(urlsplit(seen_url).query) == {'signing_algo': [signing_algo]}


async def test_fetch_completion_signature_requires_signature_kind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def missing_kind(_: str, __: Mapping[str, str]) -> FetchResponse:
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'text': 'request:response',
                    'signature': '00',
                    'signing_address': SIGNING_ADDRESS,
                    'signing_algo': 'ecdsa',
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, missing_kind)

    with pytest.raises(ApiError) as malformed:
        await cloud_client().fetch_completion_signature('completion-id')
    assert malformed.value.failure.code == 'api.invalid_response'


@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
def test_plural_matcher_preserves_nonadjacent_and_repeated_reports(
    signing_algo,
) -> None:
    address = 'ab' * (20 if signing_algo == 'ecdsa' else 32)
    signature = replace(
        model_signature(),
        signer=SigningIdentity(signing_algo=signing_algo, signing_address=address),
    )
    first_model_attestation = verified_model_attestation_for_signer(signature.signer)
    second_model_attestation = replace(
        first_model_attestation,
        signer=replace(
            first_model_attestation.signer, signing_address='0X' + address.upper()
        ),
        deployment=replace(
            first_model_attestation.deployment, app_compose='{"name":"second"}'
        ),
    )
    other_model_attestation = verified_model_attestation_for_signer(
        SigningIdentity(
            signing_algo=signing_algo, signing_address='44' * (len(address) // 2)
        )
    )
    other_algorithm_attestation = verified_model_attestation_for_signer(
        SigningIdentity(
            signing_algo='ed25519' if signing_algo == 'ecdsa' else 'ecdsa',
            signing_address='ab' * (32 if signing_algo == 'ecdsa' else 20),
        )
    )
    model_attestations = [
        other_model_attestation,
        first_model_attestation,
        other_algorithm_attestation,
        second_model_attestation,
        second_model_attestation,
    ]

    matching_attestations = find_model_attestations_for_signature(
        model_attestations, signature
    )

    assert matching_attestations == (
        first_model_attestation,
        second_model_attestation,
        second_model_attestation,
    )
    for candidates in (
        [],
        [other_model_attestation],
        [other_algorithm_attestation],
    ):
        with pytest.raises(ApiError) as missing:
            find_model_attestations_for_signature(candidates, signature)
        assert missing.value.failure.code == 'api.model_attestation_signer_not_found'


def test_model_signature_helpers_reject_a_gateway_signature() -> None:
    signature = CompletionSignatureReference(
        kind='gateway',
        signer=SigningIdentity(signing_algo='ecdsa', signing_address=SIGNING_ADDRESS),
    )

    with pytest.raises(ApiError) as raised:
        find_model_attestations_for_signature(
            [verified_model_attestation_for_signer(signature.signer)],
            signature,
        )

    assert raised.value.failure.code == 'api.invalid_input'
    assert raised.value.failure.details == {
        'field': 'signature.kind',
        'reason': 'unsupported_value',
        'expected': 'provider_tee',
        'actual': 'gateway',
    }


async def test_model_attestation_fetch_rejects_invalid_signing_address_before_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests = 0

    async def fake_fetch(*_: object, **__: object) -> FetchResponse:
        nonlocal requests
        requests += 1
        raise AssertionError('invalid helper input must not make a request')

    monkeypatch.setattr(cloud_api, 'default_fetch', fake_fetch)

    with pytest.raises(ApiError) as raised:
        await cloud_client().fetch_model_attestations(
            'canonical-model',
            signing_address='not-hex',
        )

    assert raised.value.failure.code == 'api.invalid_input'
    assert raised.value.failure.details == {
        'field': 'signing_address',
        'reason': 'invalid_hex',
    }
    assert requests == 0


@pytest.mark.parametrize(
    ('signing_address', 'details'),
    (
        pytest.param(
            'not-hex',
            {
                'field': 'signature.signer.signing_address',
                'reason': 'invalid_hex',
            },
            id='invalid-hex',
        ),
        pytest.param(
            '11' * 19,
            {
                'field': 'signature.signer.signing_address',
                'reason': 'wrong_length',
                'expected': '20-byte hexadecimal signing address',
                'actual': '19 bytes',
            },
            id='wrong-length',
        ),
    ),
)
def test_model_selection_rejects_malformed_manual_signer_input_as_api_error(
    signing_address: str,
    details: dict[str, str],
) -> None:
    signature = CompletionSignatureReference(
        kind='provider_tee',
        signer=SigningIdentity(signing_algo='ecdsa', signing_address=signing_address),
    )

    with pytest.raises(ApiError) as raised:
        find_model_attestations_for_signature([], signature)

    assert raised.value.failure.code == 'api.invalid_input'
    assert raised.value.failure.details == details


async def test_model_attestation_fetch_preserves_an_empty_collection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def no_attestations(_: str, __: Mapping[str, str]) -> FetchResponse:
        return FetchResponse(status=200, body=b'{}')

    use_fake_cloud_api_fetch(monkeypatch, no_attestations)

    fetched = await cloud_client().fetch_model_attestations('canonical-model')

    assert fetched.attestations == ()


async def test_model_attestation_fetch_checks_every_nonce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def wrong_nonce(url: str, _: Mapping[str, str]) -> FetchResponse:
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    'model_attestations': [
                        cloud_attestation(nonce),
                        cloud_attestation('44' * 32),
                    ]
                }
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, wrong_nonce)

    with pytest.raises(ApiError) as nonce_error:
        await cloud_client().fetch_model_attestations('canonical-model')
    assert nonce_error.value.failure.code == 'api.nonce_mismatch'


@pytest.mark.parametrize(
    ('metadata', 'expected'),
    [
        (ModelMetadata(provider_type='external', attestation_supported=False), False),
        (ModelMetadata(provider_type='tinfoil', attestation_supported=True), False),
        (ModelMetadata(provider_type='vllm', attestation_supported=True), True),
        (ModelMetadata(provider_type='vllm', attestation_supported=False), False),
    ],
)
def test_supports_near_model_attestation(
    metadata: ModelMetadata, expected: bool
) -> None:
    from nearai_inference_sdk.core.cloud_api import supports_near_model_attestation

    assert supports_near_model_attestation(metadata) is expected


async def test_model_attestation_provider_503_stays_retryable_http_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = json.dumps(
        {
            'error': {
                'message': (
                    'Provider error: No provider found that supports '
                    'attestation reports for model: openai/gpt-5'
                ),
                'type': 'provider_error',
            }
        }
    ).encode()

    async def provider_503(_: str, __: Mapping[str, str]) -> FetchResponse:
        return FetchResponse(status=503, body=body)

    use_fake_cloud_api_fetch(monkeypatch, provider_503)

    with pytest.raises(ApiError) as raised:
        await cloud_client().fetch_model_attestations('openai/gpt-5')

    failure = raised.value.failure
    assert failure.code == 'api.http_status'
    assert failure.details['status'] == 503
    assert failure.retryable


async def test_non_utf8_success_response_is_an_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def non_utf8(_: str, __: Mapping[str, str]) -> FetchResponse:
        return FetchResponse(status=200, body=b'\xff')

    use_fake_cloud_api_fetch(monkeypatch, non_utf8)

    with pytest.raises(ApiError) as raised:
        await cloud_client().fetch_model_attestations('canonical-model')

    assert raised.value.failure.code == 'api.invalid_json'
    assert raised.value.failure.details == {'resource': 'model_attestation'}


def test_legacy_selector_warns_and_returns_the_first_report() -> None:
    from nearai_inference_sdk import find_model_attestation_for_signature

    signature = model_signature()
    first = verified_model_attestation_for_signer(signature.signer)
    with pytest.warns(
        DeprecationWarning, match='find_model_attestations_for_signature'
    ):
        selected = find_model_attestation_for_signature(
            [first, replace(first)], signature
        )
    assert selected is first


@pytest.mark.parametrize('signing_algo', [None, 'ed25519', 'ecdsa'])
async def test_ephemeral_fetch_sends_and_binds_selected_algorithm(
    monkeypatch, signing_algo
):
    requested = {}

    async def fake_fetch(url: str, _: Mapping[str, str]) -> FetchResponse:
        requested.update(parse_qs(urlsplit(url).query))
        return FetchResponse(
            status=200,
            body=json.dumps(
                {'model_attestations': [cloud_attestation(requested['nonce'][0])]}
            ).encode(),
        )

    use_fake_cloud_api_fetch(monkeypatch, fake_fetch)

    fetched = await cloud_client().fetch_model_attestations(
        'canonical-model', key_mode='ephemeral', signing_algo=signing_algo
    )

    assert requested['key_mode'] == ['ephemeral']
    assert requested['signing_algo'] == [signing_algo or 'ed25519']
    assert fetched.client_binding.ephemeral_signing_algo == requested['signing_algo'][0]
