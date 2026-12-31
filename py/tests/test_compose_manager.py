import json
from dataclasses import replace
from unittest.mock import AsyncMock

import pytest

from nearai_inference_sdk import (
    ComposeManagerAttestation,
    CpuVerifiers,
    ModelAttestationVerifiers,
    VerificationError,
    verify_model_attestation,
)
from nearai_inference_sdk.schemas import ComposeManagerAttestationSchema

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    create_model_attestation,
    create_model_quote,
)
from .support.paths import SHARED_FIXTURES

FIXTURE = json.loads((SHARED_FIXTURES / 'compose-manager/deployment.json').read_text())


def manager_report() -> ComposeManagerAttestation:
    wire = ComposeManagerAttestationSchema.model_validate(
        {
            'actions': FIXTURE['actions'],
            'actions_hash': FIXTURE['actions_hash'],
            'nonce': NONCE,
            'quote': 'bb',
            'event_log': create_model_attestation().event_log,
        }
    )
    return ComposeManagerAttestation(
        actions=tuple(action.root for action in wire.actions),
        actions_hash=wire.actions_hash,
        nonce=wire.nonce,
        intel_quote=wire.quote,
        event_log=wire.event_log,
    )


def quote_verifier(quote: str):
    if quote == 'bb':
        return create_model_quote(
            report_data=bytes.fromhex(FIXTURE['actions_hash'] + NONCE)
        )
    return create_model_quote()


async def test_passes_authenticated_manager_evidence_to_deployment_verifier():
    async def deployment_policy(deployment):
        if deployment.compose_manager is None:
            raise ValueError('Missing Compose Manager evidence')
        assert deployment.compose_manager.actions == manager_report().actions

    attestation = create_model_attestation(compose_manager_attestation=manager_report())
    verified = await verify_model_attestation(
        attestation,
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=quote_verifier), deployment=deployment_policy
        ),
    )

    assert verified.deployment_provenance == 'verified'
    assert verified.deployment.compose_manager.actions == manager_report().actions


@pytest.mark.parametrize(
    'change,code',
    [
        (
            {'actions': ({**FIXTURE['actions'][0], 'file': 'other.yaml'},)},
            'binding.compose_manager_actions_mismatch',
        ),
        ({'nonce': 'ff' * 32}, 'binding.nonce_mismatch'),
    ],
)
async def test_rejects_tampered_or_replayed_manager_evidence_before_policy(
    change, code
):
    policy = AsyncMock()
    report = replace(manager_report(), **change)
    with pytest.raises(VerificationError) as raised:
        await verify_model_attestation(
            create_model_attestation(compose_manager_attestation=report),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=quote_verifier), deployment=policy
            ),
        )
    assert raised.value.failure.code == code
    policy.assert_not_awaited()
