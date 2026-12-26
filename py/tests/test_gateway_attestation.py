from __future__ import annotations

import json
from pathlib import Path

import pytest

from nearai_inference_sdk import (
    CpuVerifiers,
    GatewayAttestationPolicy,
    GatewayAttestationVerifiers,
    GatewayClientBinding,
    GatewayVerificationPolicy,
    TdxBootMeasurements,
    VerificationError,
    verify_gateway_attestation,
)

from .support.attestation import (
    BOOT_MEASUREMENTS,
    NONCE,
    TLS_FINGERPRINT,
    create_gateway_attestation,
    create_gateway_tls_quote,
    create_model_quote,
)


@pytest.mark.parametrize(
    'case',
    json.loads(
        (
            Path(__file__).resolve().parents[2] / 'test-fixtures/boot-events.json'
        ).read_text()
    ),
    ids=lambda case: case['name'],
)
async def test_gateway_boot_measurements(case) -> None:
    quote = create_gateway_tls_quote(rt_mr3=bytes.fromhex(case['rtmr3']))
    result = verify_gateway_attestation(
        create_gateway_attestation(event_log=case['events']),
        GatewayClientBinding(nonce=NONCE, spki_fingerprint=TLS_FINGERPRINT),
        verifiers=GatewayAttestationVerifiers(cpu=CpuVerifiers(intel=lambda _: quote)),
    )
    if case['duplicate']:
        with pytest.raises(VerificationError) as rejected:
            await result
        assert rejected.value.failure.code == 'measurement.event_log_invalid'
        assert rejected.value.failure.details['reason'] == 'duplicate_boot_measurement'
    else:
        measured = (await result).deployment.runtime_measurements
        assert measured.app_id == '11' * 20
        assert measured.mr_kms == '22' * 32


@pytest.mark.parametrize('boot', [BOOT_MEASUREMENTS, None])
async def test_gateway_attestation_binds_the_observed_tls_peer(
    boot: TdxBootMeasurements | None,
) -> None:
    result = await verify_gateway_attestation(
        create_gateway_attestation(),
        GatewayClientBinding(
            nonce=NONCE,
            spki_fingerprint=TLS_FINGERPRINT,
        ),
        verifiers=GatewayAttestationVerifiers(
            cpu=CpuVerifiers(
                intel=lambda _: create_gateway_tls_quote(boot_measurements=boot)
            )
        ),
    )
    assert result.boot_measurements == boot
    assert result.tls_binding.kind == 'attested'
    assert result.tls_binding.spki_fingerprint == TLS_FINGERPRINT


async def test_gateway_attestation_requires_a_peer_for_tls_bound_evidence() -> None:
    with pytest.raises(VerificationError) as missing_peer:
        await verify_gateway_attestation(
            create_gateway_attestation(),
            GatewayClientBinding(nonce=NONCE),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_gateway_tls_quote())
            ),
        )
    assert missing_peer.value.failure.code == 'binding.spki_fingerprint_required'


async def test_gateway_attestation_rejects_a_different_peer() -> None:
    with pytest.raises(VerificationError) as mismatch:
        await verify_gateway_attestation(
            create_gateway_attestation(),
            GatewayClientBinding(
                nonce=NONCE,
                spki_fingerprint='44' * 32,
            ),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_gateway_tls_quote())
            ),
        )
    assert mismatch.value.failure.code == 'binding.spki_fingerprint_mismatch'


async def test_gateway_attestation_uses_signer_nonce_binding_without_tls_fingerprint() -> (
    None
):
    quote = create_model_quote()
    result = await verify_gateway_attestation(
        create_gateway_attestation(
            spki_fingerprint=None,
            reported_quote_data=quote.report_data.hex(),
        ),
        GatewayClientBinding(nonce=NONCE),
        verifiers=GatewayAttestationVerifiers(cpu=CpuVerifiers(intel=lambda _: quote)),
    )

    assert result.tls_binding.kind == 'none'
    assert result.tls_binding.spki_fingerprint is None


@pytest.mark.parametrize(
    ('status', 'accepted'),
    [('OutOfDate', ('UpToDate',)), ('UpToDate', ())],
    ids=['restricted-statuses', 'empty-denies-all'],
)
async def test_gateway_attestation_honors_accepted_tcb_statuses(
    status, accepted
) -> None:
    with pytest.raises(VerificationError) as rejected:
        await verify_gateway_attestation(
            create_gateway_attestation(),
            GatewayClientBinding(
                nonce=NONCE,
                spki_fingerprint=TLS_FINGERPRINT,
            ),
            policy=GatewayAttestationPolicy(accepted_tcb_statuses=accepted),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(
                    intel=lambda _: create_gateway_tls_quote(
                        tcb_status=status, advisory_ids=('example-advisory',)
                    )
                )
            ),
        )

    assert rejected.value.failure.code == 'policy.tcb_status_not_allowed'
    assert rejected.value.failure.details == {
        'actual': status,
        'accepted': list(accepted),
        'advisoryIds': ['example-advisory'],
    }


async def test_conflicting_gateway_claim_precedes_tls_and_event_replay():
    quote = create_gateway_tls_quote(report_data=bytes(64))
    with pytest.raises(VerificationError) as rejected:
        await verify_gateway_attestation(
            create_gateway_attestation(event_log='['),
            GatewayClientBinding(nonce=NONCE),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
    assert rejected.value.failure.code == 'binding.report_data_mismatch'
    assert rejected.value.failure.details == {'source': 'reportedQuoteData'}


async def test_gateway_attestation_rejects_deployment_policy():
    with pytest.raises(VerificationError, match='verify_deployment') as rejected:
        await verify_gateway_attestation(
            create_gateway_attestation(),
            GatewayClientBinding(nonce=NONCE, spki_fingerprint=TLS_FINGERPRINT),
            policy=GatewayVerificationPolicy(
                deployment=lambda _: pytest.fail('unexpected callback')
            ),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: pytest.fail('unexpected quote'))
            ),
        )
    assert rejected.value.failure.code == 'input.invalid'
    assert rejected.value.failure.details == {
        'field': 'policy.deployment',
        'reason': 'unsupported_policy',
    }
