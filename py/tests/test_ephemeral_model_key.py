import json
from pathlib import Path

import pytest

from nearai_inference_sdk.core.attestation_model import (
    verify_ephemeral_model_report_data,
)
from nearai_inference_sdk.utils.errors import VerificationError


def test_ephemeral_model_key_binds_model_signer_and_nonce() -> None:
    source = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/ephemeral-model-key.json'
    )
    fixture = json.loads(source.read_text())
    nonce, signer, model = (fixture[field] for field in ('nonce', 'signer', 'model'))
    report = bytes.fromhex(fixture['report_data'])
    verify_ephemeral_model_report_data(report, nonce, signer, model)

    kms_binding = bytes.fromhex(signer + nonce)
    for evidence, expected_nonce, key, requested_model in (
        (report, nonce, signer, 'different-model'),
        (report, nonce, '11' * 32, model),
        (report, '11' * 32, signer, model),
        (kms_binding, nonce, signer, model),
    ):
        with pytest.raises(VerificationError):
            verify_ephemeral_model_report_data(
                evidence, expected_nonce, key, requested_model
            )

    key = fixture['ecdsa_public_key']
    report = bytes.fromhex(fixture['ecdsa_report_data'])
    verify_ephemeral_model_report_data(report, nonce, key, model, 'ecdsa')
    with pytest.raises(VerificationError):
        verify_ephemeral_model_report_data(report, nonce, '11' * 64, model, 'ecdsa')
    with pytest.raises(VerificationError):
        verify_ephemeral_model_report_data(report, nonce, signer, model, 'ed25519')


@pytest.mark.parametrize('selected_index', [0, 1])
@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
@pytest.mark.parametrize('ephemeral', [False, True])
async def test_session_selects_once_and_binds_receipts(
    monkeypatch, selected_index, signing_algo, ephemeral
):
    import hashlib
    from dataclasses import replace
    from unittest.mock import Mock

    import httpx
    from eth_account.messages import encode_defunct

    from nearai_inference_sdk.core import inference_client
    from nearai_inference_sdk.types.attestation_common import SigningIdentity
    from nearai_inference_sdk.types.chat import CompletionSignature

    from .support.gateway import MODEL, Gateway

    gateways = [Gateway(signing_algo, seed=bytes([seed]) * 32) for seed in (7, 8)]
    gateway = gateways[0]
    gateways[1].quotes = gateway.quotes
    original_handle = gateway.handle

    async def handle(request):
        if (
            request.url.path == '/v1/attestation/report'
            and 'model' in request.url.params
        ):
            nonce = request.url.params['nonce']
            reports = [g.attestation(nonce) for g in gateways]
            if ephemeral:
                model_bytes = MODEL.encode()
                for report in reports:
                    digest = hashlib.sha256(
                        f'nearai-ephemeral-{signing_algo}-model-key-v1\0'.encode()
                        + bytes.fromhex(report['signing_public_key'])
                        + len(model_bytes).to_bytes(4, 'big')
                        + model_bytes
                        + b'\0'
                    ).digest()
                    data = digest + bytes.fromhex(nonce)
                    report.update(
                        key_mode='ephemeral', model_name=MODEL, report_data=data.hex()
                    )
                    quote_id = report['intel_quote']
                    gateway.quotes[quote_id] = replace(
                        gateway.quotes[quote_id], report_data=data
                    )
            if ephemeral:
                reports.append({**reports[0], 'key_mode': 'future'})
                malformed = {k: v for k, v in reports[0].items() if k != 'intel_quote'}
                reports.insert(0, malformed)
                reports.append(malformed)
            return httpx.Response(200, json={'model_attestations': reports})
        return await original_handle(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    choose = Mock(side_effect=lambda reports: reports[selected_index])
    monkeypatch.setattr(inference_client.random, 'choice', choose)

    async with gateway.client(
        e2ee_version=4, model_key_mode='ephemeral' if ephemeral else None
    ) as client:
        session = await client._start_verification(MODEL)
        chosen = selected_index if ephemeral else 0
        assert session.model_key.public_key == gateways[chosen].public_key
        assert await client._start_verification(MODEL) is session
        assert choose.call_count == int(ephemeral)
        if ephemeral:
            assert len(choose.call_args.args[0]) == 2
            rotated = session.next_candidate()
            assert (
                rotated.model_key.public_key == gateways[1 - selected_index].public_key
            )
            assert rotated.next_candidate() is None
            assert (
                rotated.attestation_result.verified_at
                == session.attestation_result.verified_at
            )

            choose.side_effect = lambda reports: reports[1 - selected_index]
            now = inference_client.monotonic()
            monkeypatch.setattr(inference_client, 'monotonic', lambda: now + 3601)
            refreshed = await client._start_verification(MODEL)
            assert (
                refreshed.model_key.public_key
                == gateways[1 - selected_index].public_key
            )
            assert choose.call_count == 2
            assert session.model_key.public_key == gateways[chosen].public_key

        request, response = f'{{"model":"{MODEL}"}}'.encode(), b'{"id":"receipt"}'
        text = f'{MODEL}:{hashlib.sha256(request).hexdigest()}:{hashlib.sha256(response).hexdigest()}'
        for index, signer in enumerate(gateways):
            signature = CompletionSignature(
                kind='provider_tee',
                signer=SigningIdentity(
                    signing_algo=signing_algo, signing_address=signer.address
                ),
                signed_text=text,
                signature=(
                    signer.key.sign(text.encode()).signature.hex()
                    if signing_algo == 'ed25519'
                    else signer.key.sign_message(
                        encode_defunct(text=text)
                    ).signature.hex()
                ),
            )
            if index == chosen:
                receipt = session.verify_response(
                    'receipt', request, response, signature
                )
                assert receipt.attestations == (
                    session.attestation_result.models[chosen],
                )
            else:
                with pytest.raises(VerificationError) as error:
                    session.verify_response('receipt', request, response, signature)
                assert error.value.failure.code == 'signature.signer_mismatch'


def test_shared_vectors_cover_algorithms_utf8_and_tls():
    fixture = json.loads(
        (
            Path(__file__).resolve().parents[2]
            / 'test-fixtures/ephemeral-model-key.json'
        ).read_text()
    )
    for vector in fixture['vectors']:
        args = (
            bytes.fromhex(vector['report_data']),
            fixture['nonce'],
            vector['public_key'],
            vector['model'],
            vector['algorithm'],
        )
        verify_ephemeral_model_report_data(
            *args, tls_fingerprint=vector['tls_fingerprint']
        )
        with pytest.raises(VerificationError):
            verify_ephemeral_model_report_data(
                *args[:3],
                'other-model',
                args[4],
                tls_fingerprint=vector['tls_fingerprint'],
            )
        if vector['tls_fingerprint'] is not None:
            with pytest.raises(VerificationError):
                verify_ephemeral_model_report_data(*args)


@pytest.mark.parametrize('streaming', [False, True])
@pytest.mark.parametrize('oblivious', [False, True])
@pytest.mark.parametrize('status', [409, 429, 503])
async def test_ephemeral_refresh_after_error_without_replay(
    monkeypatch, streaming, oblivious, status
):
    import hashlib
    from dataclasses import replace

    import httpx
    import openai

    from .support.gateway import MODEL, Gateway
    from .support.gateway_ohttp import ObliviousGateway

    gateway = ObliviousGateway() if oblivious else Gateway()
    original = gateway.handle
    submitted = 0

    async def reject(request):
        nonlocal submitted
        submitted += 1
        assert request.headers['x-key-mode'] == 'ephemeral'
        assert json.loads(request.content)['stream'] == streaming
        return httpx.Response(status, json={'error': {'code': 'stale_model_key'}})

    async def handle(request):
        if request.url.path == '/v1/chat/completions':
            return await reject(request)
        response = await original(request)
        if (
            request.url.path == '/v1/attestation/report'
            and 'model' in request.url.params
        ):
            payload = response.json()
            for report in payload['model_attestations']:
                name = MODEL.encode()
                data = hashlib.sha256(
                    b'nearai-ephemeral-ed25519-model-key-v1\0'
                    + bytes.fromhex(report['signing_public_key'])
                    + len(name).to_bytes(4, 'big')
                    + name
                    + b'\0'
                ).digest() + bytes.fromhex(report['request_nonce'])
                report.update(
                    key_mode='ephemeral', model_name=MODEL, report_data=data.hex()
                )
                quote_id = report['intel_quote']
                gateway.quotes[quote_id] = replace(
                    gateway.quotes[quote_id], report_data=data
                )
            return httpx.Response(200, json=payload)
        return response

    monkeypatch.setattr(gateway, 'handle', handle)
    if oblivious:
        gateway.ohttp_gateway.handler = reject
    gateway.install(monkeypatch)
    async with gateway.client(e2ee_version=4, model_key_mode='ephemeral') as client:
        assert client._attestation_ttl == 3600
        for attempt in (1, 2):
            with pytest.raises(openai.APIStatusError) as error:
                await client.chat.completions.create(
                    model=MODEL,
                    messages=[{'role': 'user', 'content': 'hello'}],
                    stream=streaming,
                )
            assert error.value.status_code == status
            assert submitted == attempt
            assert len(gateway.model_requests) == attempt


async def test_manual_ephemeral_mode_and_runtime_validation():
    import httpx

    from nearai_inference_sdk import AttestationClient
    from nearai_inference_sdk.core.e2ee_request import prepare_e2ee_chat_request
    from nearai_inference_sdk.types.e2ee import E2eeModelKey
    from nearai_inference_sdk.utils.errors import ApiError

    from .support.gateway import MODEL, Gateway

    gateway = Gateway()
    key = E2eeModelKey(signing_algo='ed25519', public_key=gateway.public_key)
    request = httpx.Request(
        'POST',
        'https://example.test/v1/chat/completions',
        json={'model': MODEL, 'messages': []},
    )
    prepared = await prepare_e2ee_chat_request(request, key, key_mode='ephemeral')
    assert prepared.request.headers['x-key-mode'] == 'ephemeral'
    with pytest.raises(ApiError):
        await prepare_e2ee_chat_request(request, key, version=3, key_mode='ephemeral')
    client = AttestationClient()
    with pytest.raises(ApiError) as error:
        await client.fetch_model_attestations(MODEL, key_mode='future')
    assert error.value.failure.code == 'api.invalid_input'


@pytest.mark.parametrize(
    'value',
    [
        None,
        {'model_attestations': None},
        {'model_attestations': {}},
        {'model_attestations': [None, {}]},
    ],
)
def test_ephemeral_decoding_rejects_unusable_responses(value):
    from nearai_inference_sdk.core.cloud_api import _decode_model_attestation_report
    from nearai_inference_sdk.utils.errors import ApiError

    with pytest.raises(ApiError):
        _decode_model_attestation_report(value, allow_partial=True)


async def test_manual_ephemeral_ecdsa_pin_and_endpoints():
    import httpx

    from nearai_inference_sdk.core.e2ee_request import prepare_e2ee_v4_request
    from nearai_inference_sdk.types.e2ee import E2eeModelKey
    from nearai_inference_sdk.utils.errors import ApiError

    fixture = json.loads(
        (
            Path(__file__).resolve().parents[2]
            / 'test-fixtures/ephemeral-model-key.json'
        ).read_text()
    )
    public = next(
        v['public_key'] for v in fixture['vectors'] if v['algorithm'] == 'ecdsa'
    )
    for encoded in (public, '04' + public):
        key = E2eeModelKey(signing_algo='ecdsa', public_key=encoded)
        request = httpx.Request(
            'POST',
            'https://example.test/v1/chat/completions',
            json={'model': 'model', 'messages': []},
        )
        prepared = await prepare_e2ee_v4_request(request, key, key_mode='ephemeral')
        assert prepared.request.headers['x-model-pub-key'] == public
        for endpoint in (
            '/v1/embeddings',
            '/v1/messages',
            '/v1/responses',
            '/v1/rerank',
            '/v1/score',
        ):
            request = httpx.Request(
                'POST', 'https://example.test' + endpoint, json={'model': 'model'}
            )
            with pytest.raises(ApiError):
                await prepare_e2ee_v4_request(request, key, key_mode='ephemeral')


@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
@pytest.mark.parametrize(
    'status,code,rotate',
    [
        (409, 'stale_model_key', True),
        (429, 'ephemeral_replica_unavailable', True),
        (503, 'ephemeral_replica_unavailable', True),
        (429, 'rate_limit_exceeded', False),
        (503, None, False),
    ],
)
async def test_recovery_reuses_candidates_without_extending_expiry(
    monkeypatch, signing_algo, status, code, rotate
):
    import openai

    ephemeral = True
    import hashlib
    from dataclasses import replace

    import httpx

    from .support.gateway import MODEL, Gateway

    gateways = [Gateway(signing_algo, seed=bytes([seed]) * 32) for seed in (7, 8)]
    gateway = gateways[0]
    gateways[1].quotes = gateway.quotes
    original_handle = gateway.handle
    fetched = 0
    pins = []

    async def handle(request):
        nonlocal fetched
        if request.url.path == '/v1/chat/completions':
            pins.append(request.headers['x-model-pub-key'])
            return httpx.Response(status, json={'error': {'code': code}})

        if (
            request.url.path == '/v1/attestation/report'
            and 'model' in request.url.params
        ):
            fetched += 1
            nonce = request.url.params['nonce']
            reports = [g.attestation(nonce) for g in gateways]
            if ephemeral:
                model_bytes = MODEL.encode()
                for report in reports:
                    digest = hashlib.sha256(
                        f'nearai-ephemeral-{signing_algo}-model-key-v1\0'.encode()
                        + bytes.fromhex(report['signing_public_key'])
                        + len(model_bytes).to_bytes(4, 'big')
                        + model_bytes
                        + b'\0'
                    ).digest()
                    data = digest + bytes.fromhex(nonce)
                    report.update(
                        key_mode='ephemeral', model_name=MODEL, report_data=data.hex()
                    )
                    quote_id = report['intel_quote']
                    gateway.quotes[quote_id] = replace(
                        gateway.quotes[quote_id], report_data=data
                    )
            if ephemeral:
                reports.append({**reports[0], 'key_mode': 'future'})
                malformed = {k: v for k, v in reports[0].items() if k != 'intel_quote'}
                reports.insert(0, malformed)
                reports.append(malformed)
            return httpx.Response(200, json={'model_attestations': reports})
        return await original_handle(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee_version=4, model_key_mode='ephemeral') as client:
        first = await client._start_verification(MODEL)
        original_expiry = client._sessions[MODEL][0]
        for attempt in range(3):
            with pytest.raises(openai.APIStatusError):
                await client.chat.completions.create(
                    model=MODEL, messages=[{'role': 'user', 'content': 'hello'}]
                )
            assert len(pins) == attempt + 1
            assert fetched == (2 if rotate and attempt == 2 else 1)
            if attempt == 0:
                assert client._sessions[MODEL][0] == original_expiry
        assert (pins[0] != pins[1]) is rotate
        assert first.model_key.public_key == pins[0]
