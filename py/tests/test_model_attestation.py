from __future__ import annotations

import asyncio
import json
import time
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_utils import keccak
from nacl.signing import SigningKey

from nearai_inference_sdk import (
    ComposeManagerAttestation,
    CpuVerifiers,
    DirectModelAttestation,
    GpuVerifiers,
    ModelAttestation,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    NvidiaGpuVerifier,
    SigningIdentity,
    TdxBootMeasurements,
    VerificationError,
    create_default_nvidia_gpu_verifier,
    verify_direct_model_attestation,
    verify_model_attestation,
)
from nearai_inference_sdk.utils import nvidia
from nearai_inference_sdk.utils.errors import verification_failure
from nearai_inference_sdk.utils.fetch import FetchResponse

from .support.attestation import (
    APP_COMPOSE,
    BOOT_MEASUREMENTS,
    MODEL_CLIENT_BINDING,
    NONCE,
    create_gateway_tls_quote,
    create_model_attestation,
    create_model_quote,
    runtime_log,
)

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

    monkeypatch.setattr(nvidia, 'fetch', fake_fetch)


@pytest.fixture
def nras_verifier() -> NvidiaGpuVerifier:
    return create_default_nvidia_gpu_verifier(
        nras_url='https://nras.example/gpu', jwks_url=PROXY_JWKS_URL
    )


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
        'nearai_inference_sdk.utils.verified_cache.monotonic', lambda: now
    )
    monkeypatch.setattr(nvidia, 'fetch', fake_fetch)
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

    monkeypatch.setattr(nvidia, 'fetch', fake_fetch)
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

    monkeypatch.setattr(nvidia, 'fetch', fake_fetch)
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
        ('https://first.example/nras/v3/attest/gpu', 'https://first.example/keys'),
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
                    'headers': {'content-type': 'application/json'},
                },
            )
        )
        if (jwks_url, {}) not in expected_calls:
            expected_calls.append((jwks_url, {}))
    assert calls == expected_calls

    # The implicit verifier shares trusted keys but still submits each payload.
    calls.clear()
    await verify_model_attestation(
        create_model_attestation(nvidia_payload=payload),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=lambda _: create_model_quote())
        ),
    )
    assert [url for url, _ in calls] == [nvidia.NVIDIA_GPU_VERIFIER_API_URL]


@pytest.mark.parametrize('mode', ['standalone', 'model'])
@pytest.mark.parametrize(
    ('payload', 'code', 'reason'),
    [
        ('{', 'gpu.payload_invalid', 'invalid_json'),
        ('{}', 'gpu.payload_invalid', 'nonce_missing'),
        ('[]', 'gpu.payload_invalid', 'nonce_missing'),
        ('{"nonce":32}', 'gpu.payload_invalid', 'nonce_missing'),
        ('{"nonce":""}', 'input.invalid', 'invalid_hex'),
        ('{"nonce":"11"}', 'input.invalid', 'wrong_length'),
        (json.dumps({'nonce': 'gg' * 32}), 'input.invalid', 'invalid_hex'),
        (json.dumps({'nonce': '11 ' * 32}), 'input.invalid', 'invalid_hex'),
    ],
)
async def test_nras_factory_rejects_invalid_payload_nonce_before_network(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    payload: str,
    code: str,
    reason: str,
) -> None:
    calls: list[str] = []

    async def unexpected_fetch(url: str, **_: object) -> FetchResponse:
        calls.append(url)
        raise AssertionError('invalid evidence must not be sent')

    monkeypatch.setattr(nvidia, 'fetch', unexpected_fetch)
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
    assert raised.value.failure.code == code
    assert raised.value.failure.details['reason'] == reason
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

    assert result.tcb_status == 'UpToDate'
    assert result.report == attestation
    assert result.gpu_evidence == 'not_provided'
    assert result.deployment.app_compose == APP_COMPOSE
    assert result.deployment_provenance == 'not_checked'


@pytest.mark.parametrize(
    'verify_attestation', [verify_model_attestation, verify_direct_model_attestation]
)
@pytest.mark.parametrize('failed_verifier', ['cpu', 'gpu'])
async def test_failed_verification_awaits_sibling_cleanup(
    verify_attestation, failed_verifier
):
    started = asyncio.Event()
    cleaned_up = asyncio.Event()
    failure = verification_failure('policy.debug_enabled')

    async def pending(_value):
        started.set()
        try:
            await asyncio.Future()
        finally:
            await asyncio.sleep(0)
            cleaned_up.set()

    async def fail(_value):
        await started.wait()
        raise failure

    attestation = DirectModelAttestation(
        **vars(create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE}))),
        model_name='test-model',
    )
    async with asyncio.timeout(1):
        with pytest.raises(VerificationError) as raised:
            await verify_attestation(
                attestation,
                MODEL_CLIENT_BINDING,
                verifiers=ModelAttestationVerifiers(
                    cpu=CpuVerifiers(
                        intel=fail if failed_verifier == 'cpu' else pending
                    ),
                    gpu=GpuVerifiers(
                        nvidia=fail if failed_verifier == 'gpu' else pending
                    ),
                ),
            )
    assert raised.value is failure
    assert cleaned_up.is_set()


async def test_cancelling_model_verification_waits_for_verifier_cleanup():
    started = asyncio.Event()
    cleaned_up = asyncio.Event()

    async def verify_cpu(_quote):
        await asyncio.Future()

    async def verify_gpu(_payload):
        started.set()
        try:
            await asyncio.Future()
        finally:
            # CPU cancellation finishes first, while GPU cleanup still awaits I/O.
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


async def test_model_attestation_uses_signer_nonce_report_data_binding() -> None:
    result = await verify_model_attestation(
        create_model_attestation(),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=lambda _: create_model_quote())
        ),
    )

    assert not hasattr(result, 'tls_binding')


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


async def test_gpu_evidence_requires_an_echoed_nonce() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload='{}'),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )

    assert raised.value.failure.code == 'gpu.payload_invalid'
    assert raised.value.failure.details == {'reason': 'nonce_missing'}


@pytest.mark.parametrize(
    'change,reason',
    [
        ({'event_type': None}, 'invalid_event_type'),
        ({'event_type': 0}, 'invalid_event_type'),
        ({'event': 'test:name'}, 'invalid_event_name'),
        ({'imr': 2}, 'no_events'),
        ({'event': 'test'}, 'missing_system_ready'),
    ],
)
async def test_runtime_event_validation(change, reason):
    events, rtmr = runtime_log((change.get('event', 'system-ready'), ''))
    if 'imr' in change:
        events[0].update(change)
        rtmr = bytes(48)
    elif 'event_type' in change:
        if change['event_type'] is None:
            del events[0]['event_type']
        else:
            events[0].update(change)
    with pytest.raises(VerificationError) as error:
        await verify_model_attestation(
            create_model_attestation(event_log=events),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote(rt_mr3=rtmr))
            ),
        )
    assert error.value.failure.code == (
        'measurement.rtmr3_mismatch'
        if reason in ('no_events', 'missing_system_ready')
        else 'measurement.event_log_invalid'
    )
    assert error.value.failure.details['reason'] == reason


@pytest.mark.parametrize(
    'different',
    [
        None,
        'model-compose',
        'manager-compose',
        'mr_td',
        'rt_mr0',
        'rt_mr1',
        'rt_mr2',
        'missing',
        'app-id',
        'mr-kms',
        'os-image-hash',
        'empty-app-id',
        'empty-mr-kms',
        'empty-os-image-hash',
    ],
)
async def test_model_and_manager_boot_measurements(different):
    def evidence(role):
        digest = sha256(APP_COMPOSE.encode()).hexdigest()
        if different == f'{role}-compose':
            digest = '00' * 32
        events = [('compose-hash', digest.upper())]
        for name, size in [('app-id', 20), ('mr-kms', 32), ('os-image-hash', 32)]:
            if different == f'empty-{name}':
                if role == 'manager':
                    events.append((name, ''))
                continue
            if role == 'model':
                value = 'ab'
            else:
                value = '00' if name == different else 'AB'
            events.append((name, value * size))
        return runtime_log(*events, ('system-ready', ''))

    model_events, model_rtmr = evidence('model')
    manager_events, manager_rtmr = evidence('manager')
    manager_boot = BOOT_MEASUREMENTS
    if different in ('mr_td', 'rt_mr0', 'rt_mr1', 'rt_mr2'):
        manager_boot = replace(manager_boot, **{different: bytes(48)})
    elif different == 'missing':
        manager_boot = None
    actions_hash = sha256(b'[]').digest()
    manager = ComposeManagerAttestation(
        actions=(),
        actions_hash=actions_hash.hex(),
        nonce=NONCE,
        intel_quote='bb',
        event_log=manager_events,
    )
    quotes = {
        'aa': create_model_quote(
            rt_mr3=model_rtmr, boot_measurements=BOOT_MEASUREMENTS
        ),
        'bb': create_model_quote(
            report_data=actions_hash + bytes.fromhex(NONCE),
            rt_mr3=manager_rtmr,
            boot_measurements=manager_boot,
        ),
    }
    result = verify_model_attestation(
        create_model_attestation(
            event_log=model_events, compose_manager_attestation=manager
        ),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=quotes.__getitem__)),
    )
    if different is None:
        assert (await result).deployment.compose_manager is not None
    else:
        with pytest.raises(VerificationError) as error:
            await result
        assert error.value.failure.code == (
            'measurement.app_compose_mrconfigid_mismatch'
            if different.endswith('-compose')
            else 'binding.compose_manager_boot_mismatch'
        )


async def test_model_attestation_rejects_an_invalid_event_log_entry() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(event_log='[{}]'),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )

    assert raised.value.failure.code == 'measurement.event_log_invalid'
    assert raised.value.failure.details == {
        'path': 'eventLog[0].digest',
        'reason': 'invalid_type',
        'expected': 'string',
    }


async def test_model_attestation_rejects_boolean_event_types() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(
                event_log=[
                    {
                        'digest': '00' * 48,
                        'imr': 3,
                        'event_type': True,
                    }
                ]
            ),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )

    assert raised.value.failure.code == 'measurement.event_log_invalid'
    assert raised.value.failure.details == {
        'path': 'eventLog[0].event_type',
        'reason': 'invalid_type',
        'expected': 'unsigned 32-bit integer',
    }


async def test_model_attestation_rejects_invalid_serialized_event_log() -> None:
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(event_log='['),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )

    assert raised.value.failure.code == 'measurement.event_log_invalid'
    assert raised.value.failure.details == {
        'path': 'eventLog',
        'reason': 'invalid_json',
    }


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


async def test_measurement_and_deployment_policy_are_bound_to_quote() -> None:
    deployment_calls: list[str] = []

    async def verify_deployment(deployment) -> None:
        deployment_calls.append(deployment.app_compose)

    result = await verify_model_attestation(
        create_model_attestation(),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
            deployment=verify_deployment,
        ),
    )
    assert deployment_calls == [APP_COMPOSE]
    assert result.deployment_provenance == 'verified'

    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(app_compose='{"changed":true}'),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote())
            ),
        )
    assert raised.value.failure.code == 'measurement.app_compose_mrconfigid_mismatch'
