"""Live Gateway tests. Run explicitly with uv run pytest e2e."""

import asyncio

import openai.resources.chat
import pytest

from e2e.helpers import required_env, retry_receipt, same_signer, selected_models
from nearai_inference_sdk import (
    AttestationVerificationResult,
    E2eeVersion,
    InferenceClient,
    ModelAttestationPolicy,
    ModelVerificationOptions,
    SigningAlgo,
    VerifiedCompletionResult,
)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('e2ee', 'signing_algo', 'ohttp', 'e2ee_version'),
    [
        (False, 'ed25519', False, 3),
        (True, 'ed25519', False, 3),
        (True, 'ecdsa', False, 3),
        (True, 'ed25519', True, 3),
        (True, 'ed25519', False, 4),
        (True, 'ecdsa', False, 4),
        (True, 'ed25519', True, 4),
    ],
    ids=[
        'unencrypted',
        'ed25519-e2ee',
        'ecdsa-e2ee',
        'ohttp-e2ee',
        'ed25519-e2ee-v4',
        'ecdsa-e2ee-v4',
        'ohttp-e2ee-v4',
    ],
)
@pytest.mark.parametrize('official', [False, True])
async def test_inference_client_verifies_json_and_streams(
    e2ee: bool,
    signing_algo: SigningAlgo,
    ohttp: bool,
    e2ee_version: E2eeVersion,
    official: bool,
) -> None:
    for index, model in enumerate(selected_models('chat', 'near')):
        async with (
            asyncio.timeout(180),
            InferenceClient(
                required_env('NEARAI_API_KEY'),
                max_retries=2,
                base_url=required_env('NEARAI_BASE_URL'),
                signing_algo=signing_algo,
                e2ee=e2ee,
                e2ee_version=e2ee_version,
                ohttp=ohttp,
                model_verification=ModelVerificationOptions(
                    policy=ModelAttestationPolicy(gpu_evidence='required'),
                ),
            ) as inference_client,
            openai.AsyncOpenAI(
                api_key=required_env('NEARAI_API_KEY'),
                base_url=required_env('NEARAI_BASE_URL'),
                http_client=inference_client.http_client,
                max_retries=0,
            ) as external,
        ):
            # Explicit preflight shares its verified session with both Chat calls.
            preflight = await inference_client.verify(model)
            for stream in (False, True):
                receipt = await verify_client_chat(
                    inference_client,
                    external.chat if official else inference_client.chat,
                    model,
                    signing_algo,
                    stream,
                    preflight=preflight,
                )
                if e2ee_version == 4 or (
                    index == 0
                    and e2ee
                    and signing_algo == 'ed25519'
                    and not (official or ohttp)
                ):
                    assert receipt.signature_kind == 'provider_tee'


@pytest.mark.asyncio
@pytest.mark.parametrize('provider', ['chutes', 'external'])
@pytest.mark.parametrize('official', [False, True])
async def test_inference_client_verifies_gateway_only_receipts(
    provider: str, official: bool
) -> None:
    for model in selected_models('chat', provider):
        async with (
            asyncio.timeout(180),
            InferenceClient(
                required_env('NEARAI_API_KEY'),
                max_retries=2,
                base_url=required_env('NEARAI_BASE_URL'),
                e2ee=False,
            ) as inference_client,
            openai.AsyncOpenAI(
                api_key=required_env('NEARAI_API_KEY'),
                base_url=required_env('NEARAI_BASE_URL'),
                http_client=inference_client.http_client,
                max_retries=0,
            ) as external,
        ):
            preflight = await inference_client.verify(model)
            # Chutes streaming is separately provider-gated; use JSON only.
            streams = (False,) if provider == 'chutes' else (False, True)
            for stream in streams:
                verified = await verify_client_chat(
                    inference_client,
                    external.chat if official else inference_client.chat,
                    model,
                    'ed25519',
                    stream,
                    preflight=preflight,
                )
                assert verified.signature_kind == 'gateway'


async def verify_client_chat(
    inference_client: InferenceClient,
    chat: openai.resources.chat.AsyncChat,
    model: str,
    signing_algo: SigningAlgo,
    stream: bool,
    *,
    preflight: AttestationVerificationResult,
) -> VerifiedCompletionResult:
    response = await chat.completions.create(
        model=model,
        messages=[{'role': 'user', 'content': 'Reply with the single word OK.'}],
        max_completion_tokens=1024,
        stream=stream,
    )
    if stream:
        completion_id = None
        content = ''
        finish_reason = None
        async with response:
            async for chunk in response:
                if completion_id is not None:
                    assert chunk.id == completion_id
                completion_id = chunk.id
                for choice in chunk.choices:
                    content += choice.delta.content or ''
                    if choice.finish_reason is not None:
                        finish_reason = choice.finish_reason
        assert completion_id, 'SSE must contain a completion ID'
        assert finish_reason == 'stop', 'SSE must complete without truncation'
        assert content.strip(), 'Expected non-empty Chat content'
    else:
        completion_id = response.id
        assert completion_id
        assert response.choices[0].finish_reason == 'stop'
        assert (response.choices[0].message.content or '').strip(), (
            'Expected non-empty Chat content'
        )

    # Verify retained wire bytes only after the response has been consumed.
    verified = await retry_receipt(
        lambda: inference_client.verify_response(completion_id)
    )
    assert verified.id == completion_id
    assert verified.signature.signer.signing_algo == signing_algo
    if verified.signature_kind == 'provider_tee':
        selected = next(
            report
            for report in preflight.models
            if report.signer.signing_algo == signing_algo
            and report.signing_public_key is not None
        )
        expected = tuple(
            report
            for report in preflight.models
            if same_signer(report.signer, selected.signer)
        )
        assert same_signer(verified.signature.signer, selected.signer)
        assert verified.attestations == expected
    else:
        assert verified.attestation is preflight.gateway
        assert not hasattr(verified, 'attestations')
    return verified
