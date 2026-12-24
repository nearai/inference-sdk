import json
from dataclasses import replace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import pytest

from nearai_inference_sdk import (
    ComposeManagerAttestation,
    CpuVerifiers,
    DirectAttestationClient,
    DirectClientBinding,
    DirectModelAttestation,
    FetchedDirectModelAttestations,
    ModelAttestationVerifiers,
    VerificationError,
    verify_direct_model_attestations,
    verify_model_attestation,
)
from nearai_inference_sdk.core import cloud_api
from nearai_inference_sdk.schemas import ComposeManagerAttestationSchema
from nearai_inference_sdk.utils.fetch import FetchResponse

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    cloud_attestation,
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


@pytest.mark.parametrize('direct', [False, True])
async def test_passes_authenticated_manager_evidence_to_deployment_verifier(direct):
    async def deployment_policy(deployment):
        if deployment.compose_manager is None:
            raise ValueError('Missing Compose Manager evidence')
        assert deployment.compose_manager.actions == manager_report().actions

    attestation = create_model_attestation(compose_manager_attestation=manager_report())
    if direct:
        serving = DirectModelAttestation(**vars(attestation), model_name='glm-5.2')
        fetched = FetchedDirectModelAttestations(
            serving_attestation=serving,
            attestations=(serving,),
            client_binding=DirectClientBinding(nonce=NONCE),
        )
        verifiers = ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=quote_verifier), deployment=deployment_policy
        )
        result = await verify_direct_model_attestations(fetched, verifiers=verifiers)
        sibling = replace(serving, intel_quote='cc', compose_manager_attestation=None)
        with pytest.raises(VerificationError) as error:
            await verify_direct_model_attestations(
                replace(fetched, attestations=(sibling, serving)), verifiers=verifiers
            )
        assert error.value.failure.code == 'provenance.verification_failed'
        verified = result.serving_attestation
    else:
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


async def test_nested_only_manager_is_not_serving_evidence(monkeypatch):
    async def fetch(url, **kwargs):
        nonce = parse_qs(urlsplit(url).query)['nonce'][0]
        report = cloud_attestation(nonce, model_name='test', tls_cert_fingerprint=None)
        manager = {
            'actions': [],
            'actions_hash': '00' * 32,
            'nonce': nonce,
            'quote': 'bb',
            'event_log': [],
        }
        return FetchResponse(
            status=200,
            body=json.dumps(
                {
                    **report,
                    'all_attestations': [
                        {**report, 'compose_manager_attestation': manager}
                    ],
                }
            ).encode(),
        )

    monkeypatch.setattr(cloud_api, 'default_fetch', fetch)
    result = await DirectAttestationClient(
        'https://model.example/v1'
    ).fetch_model_attestations(signing_algo='ecdsa')
    assert result.serving_attestation.compose_manager_attestation is None
