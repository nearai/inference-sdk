"""Shared live-test configuration, sample requests and receipt retries."""

import asyncio
import json
import os
from collections.abc import Awaitable, Callable
from pathlib import Path

from nearai_inference_sdk import (
    ApiError,
    ModelAttestationPolicy,
    ModelVerificationOptions,
    SigningIdentity,
    SystemOneParams,
)

CASES = json.loads(
    (Path(__file__).resolve().parents[2] / 'e2e/live-cases.json').read_text()
)


def chat_model_verification(provider: str) -> ModelVerificationOptions | None:
    if provider != 'near':
        return None
    return ModelVerificationOptions(
        policy=ModelAttestationPolicy(gpu_evidence='required')
    )


def same_signer(left: SigningIdentity, right: SigningIdentity) -> bool:
    return (
        left.signing_algo == right.signing_algo
        and left.signing_address.lower().removeprefix('0x')
        == right.signing_address.lower().removeprefix('0x')
    )


def required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f'{name} is required for live E2E tests')
    return value


def endpoint_models(endpoint: str, *, ephemeral: bool = False) -> list[tuple[str, str]]:
    selected = json.loads(required_env('NEARAI_E2E_MODELS'))
    models = [
        (model['id'], model['provider'])
        for model in selected
        if model['endpoint'] == endpoint and (not ephemeral or model.get('ephemeral'))
    ]
    assert models, f'Expected {endpoint} models from the catalog'
    return models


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
