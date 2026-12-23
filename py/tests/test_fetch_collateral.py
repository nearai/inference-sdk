"""Exercise raw vendor material downloads against the offline verification path."""

import json
from hashlib import sha256
from unittest.mock import Mock
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from dcap_qvl import Quote

from nearai_inference_sdk import (
    ComposeManagerAttestation,
    GatewayClientBinding,
    ModelAttestationVerifiers,
    VerificationError,
    create_default_intel_cpu_verifier,
    verify_model_attestation,
)
from nearai_inference_sdk.attestation import cpu as model_hardware
from nearai_inference_sdk.attestation.collateral import (
    fetch_gateway_collateral,
    fetch_model_collateral,
)
from nearai_inference_sdk.attestation.verifiers import create_client_verifiers
from nearai_inference_sdk.hardware import amd, intel, nvidia
from nearai_inference_sdk.transport.verification import FetchResponse

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    create_gateway_attestation,
    create_model_attestation,
    create_model_quote,
)
from .support.paths import SHARED_FIXTURES
from .test_local_attestation import FIXTURES, cpu_collateral
from .test_model_attestation import NRAS_TEST_JWK, nras_jwt
from .test_snp_collateral import collateral_response

QUOTE = (FIXTURES / 'tdx_quote').read_bytes().hex()
BINDING = GatewayClientBinding(nonce=NONCE)
MANAGER = ComposeManagerAttestation(
    actions=(),
    actions_hash='',
    nonce=NONCE,
    intel_quote=QUOTE,
    event_log=[],
)


def pcs_response(url):
    raw = cpu_collateral().collateral
    resource = urlsplit(url).path.rsplit('/', 1)[-1]
    if resource in ('rootcacrl', 'IntelSGXRootCA.der'):
        return FetchResponse(status=200, body=raw.root_ca_crl)
    pcs = {'pckcrl': raw.pck_crl, 'tcb': raw.tcb_info, 'identity': raw.qe_identity}[
        resource
    ]
    return FetchResponse(
        status=200, body=pcs.body, headers={**pcs.headers, 'Set-Cookie': 'unrelated'}
    )


@pytest.mark.parametrize('status', [204, 206])
async def test_incomplete_pcs_and_kds_material_is_not_retried(monkeypatch, status):
    calls = []

    async def send(url, **kwargs):
        calls.append(url)
        return FetchResponse(status=status, body=b'partial' if status == 206 else b'')

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    with pytest.raises(VerificationError) as intel:
        await fetch_gateway_collateral(
            create_gateway_attestation(intel_quote=QUOTE), BINDING
        )
    assert intel.value.failure.code == 'quote.collateral_unavailable'
    assert intel.value.retryable
    assert len(calls) == 1
    assert '/pckcrl?' in calls[0]
    model = create_model_attestation(
        dstack_attestation=(SHARED_FIXTURES / 'turin-with-chain.scale')
        .read_bytes()
        .hex()
    )
    with pytest.raises(VerificationError) as amd_error:
        await fetch_model_collateral(model, MODEL_CLIENT_BINDING)
    assert amd_error.value.failure.code == 'quote.collateral_unavailable'
    assert amd_error.value.retryable
    assert len(calls) == 2
    assert calls[1].endswith('/vcek/v1/Turin/crl')


async def test_raw_pcs_round_trip_and_isolation(monkeypatch):
    calls = []

    async def send(url, **kwargs):
        assert kwargs['allow_redirects'] is False
        calls.append(url)
        return pcs_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    monkeypatch.setattr(intel, '_unix_time', lambda: 1751328000)
    report = create_gateway_attestation(intel_quote=QUOTE)
    archived = await fetch_gateway_collateral(report, BINDING)
    assert len(calls) == 4
    assert (
        calls[-1] == 'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der'
    )
    raw = archived.cpu.collateral
    assert raw.tcb_info.body == cpu_collateral().collateral.tcb_info.body
    assert set(raw.tcb_info.headers) == {'tcb-info-issuer-chain'}
    assert intel.local_quote_verifier(archived.cpu)(QUOTE).tcb_status == 'UpToDate'
    assert len(calls) == 4
    gateway, model = create_client_verifiers(None, None)
    await gateway.cpu.intel(QUOTE)
    await model.cpu.intel(QUOTE)
    assert len(calls) == 8
    await create_default_intel_cpu_verifier()(QUOTE)
    assert len(calls) == 12
    await fetch_gateway_collateral(report, BINDING)
    assert len(calls) == 16


async def test_pcs_retries_only_failed_response_and_falls_back_for_root(monkeypatch):
    calls = []

    async def send(url, **kwargs):
        resource = urlsplit(url).path.rsplit('/', 1)[-1]
        calls.append(resource)
        if resource == 'tcb' and calls.count(resource) == 1:
            return FetchResponse(status=503, body=b'', headers={'retry-after': '0'})
        if resource == 'rootcacrl':
            return FetchResponse(status=404, body=b'')
        return pcs_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    await fetch_gateway_collateral(
        create_gateway_attestation(intel_quote=QUOTE),
        BINDING,
        pccs_url='https://example.test',
    )
    assert calls == [
        'pckcrl',
        'tcb',
        'tcb',
        'identity',
        'rootcacrl',
        'IntelSGXRootCA.der',
    ]


async def test_ppid_fetch_checks_tcb_and_keeps_manager_materials_separate(monkeypatch):
    encrypted = (SHARED_FIXTURES / 'tdx-quote-encrypted-ppid').read_bytes().hex()
    chain = Quote.parse(bytes.fromhex(QUOTE)).cert_chain_pem_bytes()
    split = chain.index(b'-----BEGIN CERTIFICATE-----', 1)
    level = '000102030405060708090a0b0c0d0e0f1234'
    calls = []

    async def send(url, **kwargs):
        calls.append(url)
        if '/pckcert?' in url:
            return FetchResponse(
                status=200,
                body=chain[:split],
                headers={
                    'SGX-PCK-Certificate-Issuer-Chain': quote(chain[split:]),
                    'SGX-TCBm': level,
                },
            )
        return pcs_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    manager = ComposeManagerAttestation(
        actions=(), actions_hash='', nonce=NONCE, intel_quote=encrypted, event_log=[]
    )
    materials = await fetch_model_collateral(
        create_model_attestation(
            intel_quote=QUOTE, compose_manager_attestation=manager
        ),
        MODEL_CLIENT_BINDING,
        pccs_url='https://example.test/intel/sgx/certification/v4/',
    )
    assert len(calls) == 9
    (lookup,) = [urlsplit(url) for url in calls if '/pckcert?' in url]
    assert lookup.path == '/intel/sgx/certification/v4/pckcert'
    query = parse_qs(lookup.query)
    assert len(query['encrypted_ppid'][0]) == 768
    assert query['cpusvn'] == [level[:32].upper()]
    assert query['pcesvn'] == ['1234']
    assert materials.cpu.collateral.pck_certificate is None
    assert materials.compose_manager.collateral.pck_certificate.body == chain[:split]
    with pytest.raises(VerificationError, match='quote.verification_failed'):
        intel.local_quote_verifier(materials.compose_manager)(encrypted)
    calls.clear()
    level = 'ff' * 18
    with pytest.raises(VerificationError, match='quote.collateral_unavailable') as exc:
        await fetch_gateway_collateral(
            create_gateway_attestation(intel_quote=encrypted), BINDING
        )
    assert 'SGX-TCBm' in str(exc.value.cause)
    assert len(calls) == 1


@pytest.mark.parametrize('embedded', [False, True])
async def test_amd_materials_verify_locally_with_or_without_embedded_chain(
    monkeypatch, embedded
):
    raw = (
        (
            SHARED_FIXTURES / 'turin-with-chain.scale'
            if embedded
            else SHARED_FIXTURES / 'turin.scale'
        )
        .read_bytes()
        .hex()
    )
    calls = []

    async def send(url, **kwargs):
        calls.append(url)
        return collateral_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    monkeypatch.setattr(amd.time, 'time', lambda: 1797292800)
    materials = await fetch_model_collateral(
        create_model_attestation(dstack_attestation=raw),
        MODEL_CLIENT_BINDING,
        kds_url='https://example.test/amd/',
    )
    assert materials.cpu.kind == 'amd'
    await model_hardware._verify_snp_report(
        model_hardware._prepare(raw), amd.local_amd_cpu_verifier(materials.cpu)
    )
    assert len(calls) == (1 if embedded else 3)
    assert all(
        url.startswith('https://example.test/amd/vcek/v1/Turin/') for url in calls
    )


async def test_amd_model_propagates_intel_manager_download_failure(monkeypatch):
    model = create_model_attestation(
        dstack_attestation=(SHARED_FIXTURES / 'turin-with-chain.scale')
        .read_bytes()
        .hex(),
        compose_manager_attestation=MANAGER,
    )
    sources = {'kds_url': 'https://kds.example', 'pccs_url': 'https://pcs.example'}
    crl_url = sources['kds_url'] + '/vcek/v1/Turin/crl'
    calls = []
    fail_manager = False

    async def send(url, **kwargs):
        calls.append(url)
        if url == crl_url:
            return collateral_response(url)
        if fail_manager:
            return FetchResponse(status=503, body=b'', headers={'retry-after': '0'})
        return pcs_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    materials = await fetch_model_collateral(model, MODEL_CLIENT_BINDING, **sources)
    assert materials.cpu.kind == 'amd'
    assert materials.compose_manager.kind == 'intel'

    fail_manager = True
    calls.clear()
    with pytest.raises(VerificationError, match='quote.collateral_unavailable') as exc:
        await fetch_model_collateral(model, MODEL_CLIENT_BINDING, **sources)
    assert exc.value.retryable
    pck = sources['pccs_url'] + '/sgx/certification/v4/pckcrl'
    assert sorted(url.split('?')[0] for url in calls) == [crl_url, pck, pck, pck]


async def test_materials_reject_mismatching_nonces_before_download(monkeypatch):
    from dataclasses import replace

    async def send(*args, **kwargs):
        pytest.fail('unexpected network call')

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    wrong = 'aa' * 32
    with pytest.raises(VerificationError, match='binding.nonce_mismatch'):
        await fetch_gateway_collateral(create_gateway_attestation(nonce=wrong), BINDING)
    for fields in (
        {'nonce': wrong},
        {'compose_manager_attestation': replace(MANAGER, nonce=wrong)},
        {'nvidia_payload': json.dumps({'nonce': wrong})},
    ):
        with pytest.raises(VerificationError, match='binding.nonce_mismatch'):
            await fetch_model_collateral(
                create_model_attestation(**fields), MODEL_CLIENT_BINDING
            )


async def test_nras_materials_refresh_only_keys_and_replay_signed_verdict(monkeypatch):
    submitted = []
    gets = 0
    payload = json.dumps({'nonce': NONCE, 'evidence': 'original'})
    token = nras_jwt({})

    async def send(url, **kwargs):
        nonlocal gets
        if url == nvidia.NVIDIA_JWKS_URL:
            gets += 1
            keys = [{**NRAS_TEST_JWK, 'kid': 'old'}] if gets == 1 else [NRAS_TEST_JWK]
            body = {'keys': keys}
        elif url == nvidia.NVIDIA_GPU_VERIFIER_API_URL:
            submitted.append(kwargs['data'])
            body = [['JWT', token]]
        else:
            return pcs_response(url)
        return FetchResponse(status=200, body=json.dumps(body).encode())

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    materials = await fetch_model_collateral(
        create_model_attestation(
            dstack_attestation=(SHARED_FIXTURES / 'tdx-quote.scale').read_bytes().hex(),
            nvidia_payload=payload,
        ),
        MODEL_CLIENT_BINDING,
    )
    assert materials.gpu.attestation_jwt == token
    assert materials.gpu.request_payload == payload
    nvidia.local_gpu_verifier(materials.gpu)(payload)
    assert submitted == [payload]
    assert gets == 2


async def test_bare_model_shares_intel_only_with_its_manager(monkeypatch):
    actions = ({'action': 'compose_up', 'file': 'prod.yaml'},)
    digest = sha256(
        json.dumps(actions, sort_keys=True, separators=(',', ':')).encode()
    ).digest()
    manager = ComposeManagerAttestation(
        actions=actions,
        actions_hash=digest.hex(),
        nonce=NONCE,
        intel_quote=QUOTE,
        event_log=create_model_attestation().event_log,
    )
    report = create_model_attestation(
        intel_quote=QUOTE, compose_manager_attestation=manager
    )
    manager_quote = create_model_quote(report_data=digest + bytes.fromhex(NONCE))
    verify = Mock(side_effect=[create_model_quote(), manager_quote] * 2)
    monkeypatch.setattr(intel, '_verify_with_collateral', verify)

    calls = []

    async def send(url, **kwargs):
        calls.append(url)
        return pcs_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)

    def policy(deployment):
        deployment.compose_manager.actions[0]['file'] = 'changed.yaml'

    for expected in (4, 8):
        result = await verify_model_attestation(
            report,
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(deployment=policy),
        )
        assert result.deployment.compose_manager.actions[0]['file'] == 'prod.yaml'
        assert len(calls) == expected
    assert verify.call_count == 4
