from __future__ import annotations

import asyncio
import json
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_utils import keccak
from nacl.signing import SigningKey

from nearai_inference_sdk import (
    CpuVerifiers,
    GpuVerifiers,
    ModelAttestation,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelVerificationPolicy,
    NvidiaGpuVerifier,
    SigningIdentity,
    TdxBootMeasurements,
    VerificationError,
    VerificationFailure,
    create_default_nvidia_gpu_verifier,
    verify_model_attestation,
)
from nearai_inference_sdk.hardware import nvidia
from nearai_inference_sdk.transport import verification as fetch
from nearai_inference_sdk.transport.verification import FetchResponse

from .support.attestation import (
    APP_COMPOSE,
    BOOT_MEASUREMENTS,
    MODEL_CLIENT_BINDING,
    NONCE,
    create_gateway_tls_quote,
    create_model_attestation,
    create_model_quote,
)
from .support.paths import SHARED_FIXTURES

NRAS_TEST_KEY = ec.generate_private_key(ec.SECP384R1())
NRAS_TEST_JWK = jwt.algorithms.ECAlgorithm.to_jwk(
    NRAS_TEST_KEY.public_key(), as_dict=True
)
NRAS_TEST_JWK['kid'] = 'test-nras'
PROXY_JWKS_URL = 'https://nras.example/keys'


def nras_jwt(claims: dict[str, object], kid: str = 'test-nras') -> str:
    now = int(time.time())
    payload = {
        'iss': nvidia.NVIDIA_ISSUER,
        'exp': now + 3600,
        'nbf': now - 60,
        'iat': now - 60,
        'eat_nonce': NONCE,
        'x-nvidia-overall-att-result': True,
        **claims,
    }
    return jwt.encode(payload, NRAS_TEST_KEY, algorithm='ES384', headers={'kid': kid})


def use_fake_nras_response(monkeypatch: pytest.MonkeyPatch, body: object) -> None:
    async def fake_fetch(url: str, **__: object) -> FetchResponse:
        response = (
            {'keys': [NRAS_TEST_JWK]}
            if url in (nvidia.NVIDIA_JWKS_URL, PROXY_JWKS_URL)
            else body
        )
        return FetchResponse(status=200, body=json.dumps(response).encode())

    monkeypatch.setattr(nvidia, 'fetch_material', fake_fetch)


@pytest.fixture
def nras_verifier() -> NvidiaGpuVerifier:
    return create_default_nvidia_gpu_verifier(
        nras_url='https://nras.example/gpu', jwks_url=PROXY_JWKS_URL
    )


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'nvidia-request-errors.json').read_text()),
    ids=lambda case: f'{case["method"]}-{case["status"] or "transport"}',
)
async def test_nvidia_request_errors(monkeypatch, nras_verifier, case):
    payload = json.dumps({'nonce': NONCE})
    calls = []
    ready = asyncio.Event()

    async def send(url, *, method, data, **kwargs):
        calls.append(method)
        if method == 'POST':
            assert data == payload
        if method != case['method']:
            ready.set()
            body = {'keys': [NRAS_TEST_JWK]} if method == 'GET' else [['JWT', 'unused']]
            return FetchResponse(status=200, body=json.dumps(body).encode())
        await asyncio.wait_for(ready.wait(), timeout=2)
        if case['status'] is None:
            raise ConnectionResetError()
        headers = {'x-should-retry': 'false'} if case.get('noRetry') else {}
        return FetchResponse(status=case['status'], headers=headers, body=b'')

    monkeypatch.setattr(fetch, 'fetch', send)
    monkeypatch.setattr(asyncio, 'sleep', AsyncMock())
    with pytest.raises(VerificationError) as raised:
        await nras_verifier(payload)
    assert raised.value.failure.code == case['code']
    assert raised.value.retryable == case['retryable']
    assert raised.value.failure.details == (
        {'reason': 'transport'}
        if case['status'] is None
        else {'reason': 'http_status', 'status': case['status']}
    )
    assert calls.count('POST') == case['posts']
    assert calls.count('GET') == case['gets']


async def test_nras_refreshes_keys_that_expire_while_waiting_for_the_verdict(
    monkeypatch, nras_verifier
):
    now = 0.0
    gets = posts = 0
    keys_started = asyncio.Event()

    async def fake_fetch(url, **_):
        nonlocal now, gets, posts
        if url == PROXY_JWKS_URL:
            gets += 1
            keys_started.set()
            body = {'keys': [NRAS_TEST_JWK]}
        else:
            posts += 1
            await asyncio.wait_for(keys_started.wait(), timeout=2)
            if posts == 3:
                now = 31.5
            body = [['JWT', nras_jwt({})]]
        return FetchResponse(status=200, body=json.dumps(body).encode())

    monkeypatch.setattr(
        'nearai_inference_sdk.hardware.verified_cache.monotonic', lambda: now
    )
    monkeypatch.setattr(nvidia, 'fetch_material', fake_fetch)
    payload = json.dumps({'nonce': NONCE})
    await nras_verifier(payload)
    now = 29.9
    await nras_verifier(payload)
    assert (posts, gets) == (2, 1)
    await nras_verifier(payload)
    assert (posts, gets) == (3, 2)


@pytest.mark.parametrize('warm', [False, True])
@pytest.mark.parametrize('rotate', [True, False])
async def test_nras_refreshes_keys_once_without_reposting(
    monkeypatch, nras_verifier, warm, rotate
):
    gets = posts = 0
    first_keys = asyncio.Event()

    async def fake_fetch(url, **_):
        nonlocal gets, posts
        if url == PROXY_JWKS_URL:
            gets += 1
            first_keys.set()
            kid = 'rotated' if rotate and gets > 1 else 'test-nras'
            body = {'keys': [{**NRAS_TEST_JWK, 'kid': kid}]}
        else:
            posts += 1
            await asyncio.wait_for(first_keys.wait(), timeout=2)
            kid = 'test-nras' if warm and posts == 1 else 'rotated'
            body = [['JWT', nras_jwt({}, kid)]]
        return FetchResponse(status=200, body=json.dumps(body).encode())

    monkeypatch.setattr(nvidia, 'fetch_material', fake_fetch)
    payload = json.dumps({'nonce': NONCE})
    if warm:
        await nras_verifier(payload)
    if warm and rotate:
        await asyncio.gather(nras_verifier(payload), nras_verifier(payload))
        assert posts == 3
    elif rotate:
        await nras_verifier(payload)
        assert posts == 1
    else:
        with pytest.raises(VerificationError) as raised:
            await nras_verifier(payload)
        assert raised.value.failure.details == {'reason': 'key_not_found'}
        assert posts == (2 if warm else 1)
    assert gets == 2


async def test_nras_factories_route_evidence_and_jwks_independently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, object]]] = []
    payload = json.dumps({'nonce': NONCE, 'evidence': 'unchanged'})
    token = nras_jwt({})

    async def fake_fetch(url: str, **kwargs: object) -> FetchResponse:
        calls.append((url, kwargs))
        body = (
            {'keys': [NRAS_TEST_JWK]}
            if url
            in (
                nvidia.NVIDIA_JWKS_URL,
                'https://first.example/keys',
                'https://second.example/keys?route=keys',
            )
            else [['JWT', token]]
        )
        return FetchResponse(status=200, body=json.dumps(body).encode())

    monkeypatch.setattr(nvidia, 'fetch_material', fake_fetch)
    first = create_default_nvidia_gpu_verifier(
        nras_url='https://first.example/nras/v3/attest/gpu',
        jwks_url='https://first.example/keys',
    )
    second = create_default_nvidia_gpu_verifier(
        nras_url='https://second.example/attest?route=gpu%2Fv3',
        jwks_url='https://second.example/keys?route=keys',
    )
    default = create_default_nvidia_gpu_verifier()
    nras_only = create_default_nvidia_gpu_verifier(
        nras_url='https://first.example/nras/v3/attest/gpu'
    )
    jwks_only = create_default_nvidia_gpu_verifier(
        jwks_url='https://first.example/keys'
    )
    for verifier in (first, second, first, default, nras_only, jwks_only):
        await verifier(payload)

    expected_calls = []
    for url, jwks_url in (
        ('https://first.example/nras/v3/attest/gpu', 'https://first.example/keys'),
        (
            'https://second.example/attest?route=gpu%2Fv3',
            'https://second.example/keys?route=keys',
        ),
        ('https://first.example/nras/v3/attest/gpu', None),  # Reused keys
        (
            'https://nras.attestation.nvidia.com/v3/attest/gpu',
            'https://nras.attestation.nvidia.com/.well-known/jwks.json',
        ),
        (
            'https://first.example/nras/v3/attest/gpu',
            'https://nras.attestation.nvidia.com/.well-known/jwks.json',
        ),
        (
            'https://nras.attestation.nvidia.com/v3/attest/gpu',
            'https://first.example/keys',
        ),
    ):
        expected_calls.append(
            (
                url,
                {
                    'method': 'POST',
                    'data': payload,
                    'allow_redirects': False,
                },
            )
        )
        if jwks_url is not None:
            expected_calls.append((jwks_url, {'allow_redirects': False}))
    assert calls == expected_calls

    # A standalone check does not inherit any other verifier’s trusted keys.
    calls.clear()
    await verify_model_attestation(
        create_model_attestation(nvidia_payload=payload),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=lambda _: create_model_quote())
        ),
    )
    assert [url for url, _ in calls] == [
        nvidia.NVIDIA_GPU_VERIFIER_API_URL,
        nvidia.NVIDIA_JWKS_URL,
    ]


@pytest.mark.parametrize('mode', ['standalone', 'model'])
@pytest.mark.parametrize(
    'case', json.loads((SHARED_FIXTURES / 'nvidia-payload-errors.json').read_text())
)
async def test_nras_factory_rejects_invalid_payload_nonce_before_network(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    case: dict[str, str],
) -> None:
    payload = case['payload']
    calls: list[str] = []

    async def unexpected_fetch(url: str, **_: object) -> FetchResponse:
        calls.append(url)
        raise AssertionError('invalid evidence must not be sent')

    monkeypatch.setattr(nvidia, 'fetch_material', unexpected_fetch)
    verifier = create_default_nvidia_gpu_verifier(nras_url='https://nras.example/gpu')
    with pytest.raises(VerificationError) as raised:
        if mode == 'standalone':
            await verifier(payload)
        else:
            await verify_model_attestation(
                create_model_attestation(nvidia_payload=payload),
                MODEL_CLIENT_BINDING,
                verifiers=ModelAttestationVerifiers(
                    cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                    gpu=GpuVerifiers(nvidia=verifier),
                ),
            )
    assert raised.value.failure.code == case['code']
    assert raised.value.failure.details['reason'] == case['reason']
    assert calls == []


async def test_nras_factory_compares_payload_and_signed_nonce_as_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    use_fake_nras_response(monkeypatch, [['JWT', nras_jwt({'eat_nonce': 'AB' * 32})]])
    verifier = create_default_nvidia_gpu_verifier(nras_url='https://nras.example/gpu')
    await verifier(json.dumps({'nonce': '0X' + 'ab' * 32}))


@pytest.mark.parametrize('version', [3, 5])
async def test_amd_rejects_unsupported_report_or_cpu(version: int) -> None:
    evidence = bytearray(
        (Path(__file__).resolve().parents[2] / 'test-fixtures/milan.scale').read_bytes()
    )
    # Changing the version does not make the Milan CPU an approved Turin stepping.
    evidence[4:8] = version.to_bytes(4, 'little')
    model = ModelAttestation.from_dstack(
        nonce=NONCE,
        signer=create_model_attestation().signer,
        app_compose=APP_COMPOSE,
        dstack_attestation=evidence.hex(),
    )
    with pytest.raises(VerificationError) as error:
        await verify_model_attestation(model, MODEL_CLIENT_BINDING)
    assert error.value.failure.code == 'quote.verification_failed'


async def test_invalid_dstack_evidence_cannot_use_a_valid_intel_quote() -> None:
    model = create_model_attestation(dstack_attestation='ff')
    with pytest.raises(VerificationError) as error:
        await verify_model_attestation(
            model,
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )
    assert error.value.failure.code == 'quote.verification_failed'


@pytest.mark.parametrize('boot', [BOOT_MEASUREMENTS, None])
async def test_model_attestation_returns_verified_evidence(
    boot: TdxBootMeasurements | None,
) -> None:
    attestation = create_model_attestation()
    result = await verify_model_attestation(
        attestation,
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=lambda _: create_model_quote(boot_measurements=boot))
        ),
    )
    assert result.boot_measurements == boot
    assert not hasattr(result, 'tls_binding')
    assert result.tcb_status == 'UpToDate'
    assert result.report == attestation
    assert result.gpu_evidence == 'not_provided'
    assert result.deployment.app_compose == APP_COMPOSE


@pytest.mark.parametrize(
    ('failed', 'code', 'expected'),
    [
        ('cpu', 'quote.verification_failed', ['cpu']),
        ('gpu', 'gpu.attestation_rejected', ['cpu', 'gpu']),
    ],
)
async def test_model_verification_stops_at_first_failure(failed, code, expected):
    calls = []

    def check(name):
        calls.append(name)
        if name == failed:
            raise ValueError(name)
        return create_model_quote()

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: check('cpu')),
                gpu=GpuVerifiers(nvidia=lambda _: check('gpu')),
            ),
        )
    assert raised.value.failure.code == code
    assert str(raised.value.cause) == failed
    if failed == 'gpu':
        assert raised.value.failure.details == {'source': 'custom_verifier'}
        assert not raised.value.retryable
    assert calls == expected


async def test_gpu_verifier_preserves_sdk_error():
    original = VerificationError(
        VerificationFailure(
            code='gpu.jwks_request_failed',
            details={'reason': 'transport'},
            retryable=True,
        )
    )
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=AsyncMock(side_effect=original)),
            ),
        )
    assert raised.value.failure == original.failure


async def test_cancelling_model_verification_waits_for_verifier_cleanup():
    started = asyncio.Event()
    cleaned_up = asyncio.Event()

    async def verify_cpu(_quote):
        return create_model_quote()

    async def verify_gpu(_payload):
        started.set()
        try:
            await asyncio.Future()
        finally:
            await asyncio.sleep(0.01)
            cleaned_up.set()

    async with asyncio.timeout(1):
        verification = asyncio.create_task(
            verify_model_attestation(
                create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
                MODEL_CLIENT_BINDING,
                verifiers=ModelAttestationVerifiers(
                    cpu=CpuVerifiers(intel=verify_cpu),
                    gpu=GpuVerifiers(nvidia=verify_gpu),
                ),
            )
        )
        await started.wait()
        verification.cancel()
        with pytest.raises(asyncio.CancelledError):
            await verification
    assert cleaned_up.is_set()


@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
async def test_model_public_key_is_bound_to_the_quote_signer(signing_algo) -> None:
    if signing_algo == 'ed25519':
        public_key = bytes(SigningKey.generate().verify_key)
        address = public_key
    else:
        public_key = (
            ec.generate_private_key(ec.SECP256K1())
            .public_key()
            .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        )
        address = keccak(public_key[1:])[-20:]
    signer = SigningIdentity(signing_algo=signing_algo, signing_address=address.hex())
    quote = create_model_quote(signing_address=signer.signing_address)
    attestation = create_model_attestation(
        signer=signer, signing_public_key=public_key.hex()
    )
    verified = await verify_model_attestation(
        attestation,
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=lambda _: quote)),
    )
    expected = public_key if signing_algo == 'ed25519' else public_key[1:]
    assert verified.signing_public_key == expected.hex()

    with pytest.raises(VerificationError) as mismatch:
        await verify_model_attestation(
            replace(attestation, signing_public_key='11' * len(expected)),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
    assert mismatch.value.failure.code == 'binding.model_public_key_mismatch'


async def test_model_attestation_rejects_gateway_tls_report_data_layout() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_gateway_tls_quote())
            ),
        )

    assert raised.value.failure.code == 'binding.report_data_mismatch'
    assert raised.value.failure.details == {'source': 'signerBinding'}


@pytest.mark.parametrize(
    ('reported', 'source', 'reason'),
    [
        ('zz', 'reportedQuoteData', 'invalid_hex'),
        ('00' * 63, 'reportedQuoteData', 'wrong_length'),
        ('00' * 64, 'quoteReportData', 'wrong_length'),
    ],
)
async def test_malformed_model_report_data(reported, source, reason):
    quote = (
        create_model_quote(report_data=bytes(63))
        if source == 'quoteReportData'
        else create_model_quote()
    )
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(reported_quote_data=reported),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
    assert raised.value.failure.code == 'binding.report_data_invalid'
    expected = {'source': source, 'reason': reason, 'expectedBytes': 64}
    if reason == 'wrong_length':
        expected['actualBytes'] = 63
    assert raised.value.failure.details == expected


async def test_model_attestation_checks_reported_quote_data() -> None:
    quote = create_model_quote()

    result = await verify_model_attestation(
        create_model_attestation(reported_quote_data=quote.report_data.hex()),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=lambda _: quote)),
    )
    assert result.tcb_status == 'UpToDate'

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(reported_quote_data='44' * 64),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
    assert raised.value.failure.code == 'binding.report_data_mismatch'


@pytest.mark.parametrize(
    'algo, address, expected',
    [('ed25519', '00', 32), ('ecdsa', '00', 20), ('ed25519', 'zz', 0)],
)
async def test_model_rejects_malformed_signer_before_quote(algo, address, expected):
    intel = AsyncMock(return_value=create_model_quote())
    signer = SigningIdentity(signing_algo=algo, signing_address=address)
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(signer=signer),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=intel)),
        )
    details = {'field': 'attestation.signer.signing_address', 'reason': 'invalid_hex'}
    if expected:
        details.update(reason='wrong_length', expectedBytes=expected, actualBytes=1)
    assert raised.value.failure.code == 'input.invalid'
    assert raised.value.failure.details == details
    assert not raised.value.retryable
    intel.assert_not_called()


async def test_model_attestation_rejects_mismatched_nonce_before_quote() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nonce='44' * 32),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )

    assert raised.value.failure.code == 'binding.nonce_mismatch'
    assert raised.value.failure.details == {'source': 'attestationNonce'}


@pytest.mark.parametrize(
    ('status', 'accepted'),
    [('OutOfDate', ('UpToDate',)), ('UpToDate', ())],
    ids=['restricted-statuses', 'empty-denies-all'],
)
async def test_model_policy_default_and_explicit_tcb_allowlist(
    status, accepted
) -> None:
    quote = create_model_quote(tcb_status=status)
    result = await verify_model_attestation(
        create_model_attestation(),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=lambda _: quote)),
    )
    assert result.tcb_status == status

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            policy=ModelAttestationPolicy(accepted_tcb_statuses=accepted),
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
    assert raised.value.failure.code == 'policy.tcb_status_not_allowed'


async def test_model_gpu_policy_and_nonce_binding() -> None:
    with pytest.raises(VerificationError) as missing:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            policy=ModelAttestationPolicy(gpu_evidence='required'),
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )
    assert missing.value.failure.code == 'policy.gpu_evidence_required'

    gpu_calls: list[str] = []

    async def verify_gpu(payload: str) -> None:
        gpu_calls.append(payload)

    with pytest.raises(VerificationError) as mismatch:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': '55' * 32})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=verify_gpu),
            ),
        )
    assert mismatch.value.failure.code == 'binding.nonce_mismatch'
    assert gpu_calls == []

    result = await verify_model_attestation(
        create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
            gpu=GpuVerifiers(nvidia=verify_gpu),
        ),
    )
    assert result.gpu_evidence == 'verified'
    assert gpu_calls == [json.dumps({'nonce': NONCE})]


async def test_empty_gpu_payload_remains_invalid_supplied_json() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=''),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )
    assert raised.value.failure.code == 'gpu.payload_invalid'
    assert raised.value.failure.details == {'reason': 'invalid_json'}


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'attestation-event-errors.json').read_text()),
    ids=lambda case: case['name'],
)
async def test_event_log_errors_precede_compose_model_binding_and_gpu(case):
    intel = AsyncMock(return_value=create_model_quote())
    nvidia = AsyncMock()
    deployment = AsyncMock()
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(
                event_log=case['log'],
                app_compose='changed',
                reported_quote_data='ff' * 64,
                nvidia_payload=json.dumps({'nonce': NONCE}),
            ),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=intel),
                gpu=GpuVerifiers(nvidia=nvidia),
                deployment=deployment,
            ),
        )
    assert raised.value.failure.code == case['code']
    details = raised.value.failure.details
    assert details['reason'] == case['reason']
    assert details.get('path') == case.get('path')
    if case['reason'] == 'wrong_length':
        assert details['expectedBytes'] == 48
        assert details['actualBytes'] == 1
    if case['reason'] == 'invalid_type':
        expected = (
            'unsigned 32-bit integer'
            if case['path'].endswith(('.imr', '.event_type'))
            else 'string'
        )
        assert details['expected'] == expected
    intel.assert_awaited_once()
    nvidia.assert_not_called()
    deployment.assert_not_called()


async def test_nras_rejects_a_malformed_envelope(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
) -> None:
    use_fake_nras_response(monkeypatch, [['TOKEN', 'not-a-jwt']])

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=nras_verifier),
            ),
        )

    assert raised.value.failure.code == 'gpu.nras_response_invalid'
    assert raised.value.failure.details == {'reason': 'invalid_schema'}


async def test_nras_rejects_an_invalid_jwt(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
) -> None:
    use_fake_nras_response(monkeypatch, [['JWT', 'not-a-jwt']])

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=nras_verifier),
            ),
        )

    assert raised.value.failure.code == 'gpu.jwt_verification_failed'
    assert raised.value.failure.details == {'reason': 'invalid_claims'}


async def test_nras_rejects_a_non_boolean_verdict(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
) -> None:
    use_fake_nras_response(
        monkeypatch,
        [['JWT', nras_jwt({'x-nvidia-overall-att-result': 'PASS'})]],
    )

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=nras_verifier),
            ),
        )

    assert raised.value.failure.code == 'gpu.jwt_verification_failed'
    assert raised.value.failure.details == {'reason': 'invalid_claims'}


async def test_nras_rejects_a_false_verdict(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
) -> None:
    use_fake_nras_response(
        monkeypatch,
        [['JWT', nras_jwt({'x-nvidia-overall-att-result': False})]],
    )

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=nras_verifier),
            ),
        )

    assert raised.value.failure.code == 'gpu.attestation_rejected'
    assert raised.value.failure.details == {'source': 'nras'}


@pytest.mark.parametrize('use_factory', [False, True])
async def test_nras_verifies_a_signed_overall_token(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
    use_factory: bool,
) -> None:
    use_fake_nras_response(monkeypatch, [['JWT', nras_jwt({})]])
    result = await verify_model_attestation(
        create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
            gpu=GpuVerifiers(nvidia=nras_verifier if use_factory else None),
        ),
    )
    assert result.gpu_evidence == 'verified'


@pytest.mark.parametrize(
    ('claims', 'reason'),
    [
        ({'exp': 1}, 'expired'),
        ({'nbf': 4102444800}, 'not_yet_valid'),
        ({'iat': 4102444800}, 'not_yet_valid'),
        ({'iss': 'https://untrusted.example'}, 'invalid_claims'),
        ({'exp': None}, 'invalid_claims'),
        ({'exp': []}, 'invalid_claims'),
        ({'eat_nonce': None}, 'invalid_claims'),
        ({'eat_nonce': '0x' + NONCE}, 'invalid_claims'),
        ({'eat_nonce': '44' * 32}, 'nonce_mismatch'),
    ],
)
async def test_nras_rejects_unacceptable_signed_claims(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
    claims: dict[str, object],
    reason: str,
) -> None:
    use_fake_nras_response(monkeypatch, [['JWT', nras_jwt(claims)]])
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=nras_verifier),
            ),
        )
    assert raised.value.failure.code == 'gpu.jwt_verification_failed'
    assert raised.value.failure.details == {'reason': reason}


async def test_nras_rejects_an_invalid_jwks(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
) -> None:
    monkeypatch.setitem(NRAS_TEST_JWK, 'alg', ['ES384'])
    use_fake_nras_response(monkeypatch, [['JWT', nras_jwt({})]])

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=nras_verifier),
            ),
        )

    assert raised.value.failure.code == 'gpu.nras_response_invalid'
    assert raised.value.failure.details == {'reason': 'invalid_jwks'}


@pytest.mark.parametrize('case', ['modified', 'unknown_key', 'unsigned'])
async def test_nras_rejects_untrusted_signatures(
    monkeypatch: pytest.MonkeyPatch,
    nras_verifier: NvidiaGpuVerifier | None,
    case: str,
) -> None:
    if case == 'modified':
        token = nras_jwt({})
        header, payload, signature = token.split('.')
        replacement = ('A' if signature[0] != 'A' else 'B') + signature[1:]
        token = f'{header}.{payload}.{replacement}'
        reason = 'invalid_signature'
    elif case == 'unknown_key':
        token = nras_jwt({}, kid='unknown')
        reason = 'key_not_found'
    else:
        token = jwt.encode({'eat_nonce': NONCE}, key=None, algorithm='none')
        reason = 'unsupported_algorithm'
    use_fake_nras_response(monkeypatch, [['JWT', token]])
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=nras_verifier),
            ),
        )
    assert raised.value.failure.code == 'gpu.jwt_verification_failed'
    assert raised.value.failure.details == {'reason': reason}


@pytest.mark.parametrize('field', ['mr_config_id', 'rt_mr3'])
async def test_custom_intel_verifier_rejects_truncated_register(field):
    quote = create_model_quote()
    quote = replace(quote, **{field: getattr(quote, field)[:47]})
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
    assert raised.value.failure.code == 'quote.invalid_result'
    assert raised.value.failure.details == {
        'path': f'quote.{field}',
        'expected': '48 bytes',
        'actual': '47 bytes',
    }


async def test_model_attestation_rejects_invalid_custom_quote_results() -> None:
    quote = replace(create_model_quote(), tcb_status=[])

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )

    assert raised.value.failure.code == 'quote.invalid_result'


async def test_model_attestation_rejects_deployment_policy():
    with pytest.raises(VerificationError, match='verify_deployment') as rejected:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            policy=ModelVerificationPolicy(
                deployment=lambda *_: pytest.fail('unexpected callback')
            ),
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: pytest.fail('unexpected quote'))
            ),
        )
    assert rejected.value.failure.code == 'input.invalid'
    assert rejected.value.failure.details == {
        'field': 'policy.deployment',
        'reason': 'unsupported_policy',
    }


async def test_model_rejects_unsupported_mrconfigid_version() -> None:
    quote = create_model_quote(
        mr_config_id=b'\x02' + create_model_quote().mr_config_id[1:]
    )
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
    assert raised.value.failure.code == 'measurement.mrconfigid_invalid'
    assert raised.value.failure.details == {
        'reason': 'unsupported_version',
        'version': 2,
    }


async def test_measurements_are_bound_to_quote() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(app_compose='{"changed":true}'),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )
    assert raised.value.failure.code == 'measurement.app_compose_mrconfigid_mismatch'
