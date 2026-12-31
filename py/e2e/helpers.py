"""Shared live-test configuration, sample requests and receipt retries."""

import asyncio
import json
import os
from collections.abc import Awaitable, Callable
from pathlib import Path

from nearai_inference_sdk import (
    ApiError,
    AttestationVerificationResult,
    CpuVerifiers,
    InferenceClient,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    SigningIdentity,
    SystemOneParams,
    VerifiedCompletionResult,
    create_default_amd_cpu_verifier,
)

CASES = json.loads(
    (Path(__file__).resolve().parents[2] / 'e2e/live-cases.json').read_text()
)


def model_test_name(entry: dict) -> str:
    return f'amd/{entry["id"]}' if entry.get('amd') else entry['id']


def model_verification(entry: dict) -> ModelVerificationOptions | None:
    if entry['provider'] != 'near':
        return None
    verifiers = None
    if entry.get('amd'):
        amd = create_default_amd_cpu_verifier(kds_url=CASES['amd_kds_url'])
        verifiers = ModelAttestationVerifiers(cpu=CpuVerifiers(amd=amd))
    policy = None
    if entry['endpoint'] == 'chat':
        policy = ModelAttestationPolicy(gpu_evidence='required')
    return ModelVerificationOptions(policy=policy, verifiers=verifiers)


def same_signer(left: SigningIdentity, right: SigningIdentity) -> bool:
    return (
        left.signing_algo == right.signing_algo
        and left.signing_address.lower().removeprefix('0x')
        == right.signing_address.lower().removeprefix('0x')
    )


async def verify_chat_evidence(
    client: InferenceClient,
    model: str,
    receipt: VerifiedCompletionResult,
    preflight: AttestationVerificationResult | None,
    key_mode: str | None,
) -> AttestationVerificationResult:
    # A retry can replace the cached evidence even when the signer stays the same.
    if preflight is None or key_mode == 'ephemeral':
        preflight = await client.verify(model)

    if receipt.signature_kind == 'provider_tee':
        eligible = (
            report
            for report in preflight.models
            if report.signer.signing_algo == receipt.signature.signer.signing_algo
            and report.signing_public_key is not None
            and (
                key_mode is None or same_signer(report.signer, receipt.signature.signer)
            )
        )
        selected = next(eligible, None)
        assert selected is not None, 'Expected a verified model key'
        assert same_signer(receipt.signature.signer, selected.signer)

        expected = tuple(
            report
            for report in preflight.models
            if same_signer(report.signer, selected.signer)
        )
        assert receipt.attestations == expected
    else:
        assert receipt.attestation is preflight.gateway
        assert not hasattr(receipt, 'attestations')

    return preflight


def required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f'{name} is required for live E2E tests')
    return value


def live_models(
    endpoint: str, *, ephemeral: bool = False, pq: bool = False
) -> list[dict]:
    selected = json.loads(required_env('NEARAI_E2E_MODELS'))
    models = [
        model
        for model in selected
        if model['endpoint'] == endpoint
        and (not ephemeral or model.get('ephemeral'))
        and (not pq or (model['provider'] == 'near' and model.get('pq')))
    ]
    assert models, f'Expected {endpoint} models from the catalog'
    return models


def endpoint_models(endpoint: str) -> list[tuple[str, str]]:
    return [(model['id'], model['provider']) for model in live_models(endpoint)]


def selected_models(endpoint: str, provider: str) -> list[str]:
    models = [
        model for model, source in endpoint_models(endpoint) if source == provider
    ]
    assert models, f'Expected {provider} {endpoint} models from the catalog'
    return models


async def retry_receipt[T](lookup: Callable[[], Awaitable[T]]) -> T:
    # Retry receipt propagation only, never inference or cryptographic failures.
    for delay in (0.5, 1, 2, 4):
        try:
            return await lookup()
        except ApiError as error:
            if (
                not error.retryable
                and error.failure.code != 'api.completion_signature_unavailable'
            ):
                raise
        await asyncio.sleep(delay)
    return await lookup()


def decision_request(model: str) -> SystemOneParams:
    return {
        'model': model,
        'state': {'message': 'I was charged twice for my subscription. Please help.'},
        'questions': {
            'billing': {'type': 'noul', 'instructions': 'Is this about billing?'},
            'team': {
                'type': 'choice',
                'instructions': 'Which team should handle this?',
                'criteria': {
                    'billing': 'Payments and subscriptions',
                    'support': 'Technical issues',
                },
            },
            'urgency': {
                'type': 'score',
                'instructions': 'How urgent is this request?',
                'criteria': ['Routine', 'Needs prompt attention', 'Critical'],
            },
        },
    }
