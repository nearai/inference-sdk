"""Live Gateway tests. Run explicitly with uv run pytest e2e."""

import asyncio
import re

import pytest

from e2e.helpers import (
    CASES,
    chat_model_verification,
    live_models,
    required_env,
    retry_receipt,
    same_signer,
    selected_models,
)
from nearai_inference_sdk import (
    AttestationVerificationResult,
    InferenceClient,
    SigningAlgo,
    VerifiedCompletionResult,
)

PQ_ALGORITHMS = ('ml-dsa-65', 'ml-dsa-87')


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'mode, entry',
    [
        pytest.param(mode, entry, id=f'{mode["id"]}/{entry["id"]}')
        for entry in live_models('chat')
        for mode in CASES['chat']
        if not mode['e2ee'] or entry['provider'] == 'near'
        if mode['signing_algo'] not in PQ_ALGORITHMS
        or (entry['provider'] == 'near' and entry.get('pq'))
        if mode.get('model_key_mode') != 'ephemeral' or entry.get('ephemeral')
    ],
)
async def test_chat(mode, entry):
    model, provider = entry['id'], entry['provider']
    pq = mode['signing_algo'] in PQ_ALGORITHMS
    pq_encrypted = pq and mode['e2ee']
    expects_model = provider == 'near' and (not pq or pq_encrypted)
    key_mode = mode.get('model_key_mode')
    ephemeral = pq_encrypted or key_mode == 'ephemeral'
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
            max_retries=2,
            base_url=required_env('NEARAI_BASE_URL'),
            signing_algo=mode['signing_algo'],
            e2ee=mode['e2ee'],
            model_key_mode=key_mode,
            **({'e2ee_version': mode['version']} if 'version' in mode else {}),
            ohttp=mode['ohttp'],
            model_verification=chat_model_verification(provider)
            if expects_model
            else None,
        ) as client,
    ):
        preflight = (
            await client.verify_deployment(model) if mode['verify_first'] else None
        )
        for stream in (False,) if provider == 'chutes' else (False, True):
            receipt = await verify_client_chat(
                client, model, mode['signing_algo'], stream, pq_encrypted=pq_encrypted
            )
            if preflight is None or ephemeral:
                preflight = await client.verify_deployment(model)
            if not stream or ephemeral:
                assert preflight.gateway.tls_binding.kind == 'attested'
                assert bool(preflight.models) == expects_model
                if pq:
                    assert preflight.gateway.signer.signing_algo == mode['signing_algo']
                    assert preflight.gateway.report.signing_public_key
                if pq_encrypted:
                    assert len(preflight.models) == 1
                for report in preflight.models:
                    assert report.gpu_evidence == 'verified'
                    if entry.get('amd'):
                        measurements = report.deployment.runtime_measurements
                        assert re.fullmatch(
                            r'[0-9a-fA-F]{96}',
                            measurements.snp_launch_measurement or '',
                        )
                    if ephemeral:
                        assert report.report.key_mode == 'ephemeral'
                        assert report.report.reported_model_name == model
                        assert report.signer.signing_algo == mode['signing_algo']
                        assert report.signing_public_key
                    if pq_encrypted:
                        assert report.report.encryption_public_key
                        assert report.model_key_id == preflight.model_key.model_key_id
                assert await client.verify_deployment(model) == preflight
            assert_receipt_evidence(receipt, preflight, ephemeral=ephemeral)
            if not expects_model:
                assert receipt.signature_kind == 'gateway'
            elif mode.get('version', 4) == 4 or (
                model == selected_models('chat', 'near')[0]
                and mode['e2ee']
                and mode['signing_algo'] == 'ed25519'
                and not mode['ohttp']
            ):
                assert receipt.signature_kind == 'provider_tee'


async def verify_client_chat(
    inference_client: InferenceClient,
    model: str,
    signing_algo: SigningAlgo,
    stream: bool,
    *,
    pq_encrypted: bool = False,
) -> VerifiedCompletionResult:
    response = await inference_client.chat.completions.create(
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
                if chunk.id and chunk.id.strip():
                    if completion_id is not None:
                        assert chunk.id == completion_id
                    completion_id = chunk.id
                if chunk.choices:
                    choice = chunk.choices[0]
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
    if pq_encrypted:
        # The model receipt lookup already owns its propagation retry budget.
        verified = await inference_client.verify_response(completion_id)
    else:
        verified = await retry_receipt(
            lambda: inference_client.verify_response(completion_id)
        )
    assert verified.id == completion_id
    assert verified.signature.signer.signing_algo == signing_algo
    assert await inference_client.verify_response(completion_id) == verified
    return verified


def assert_receipt_evidence(
    verified: VerifiedCompletionResult,
    preflight: AttestationVerificationResult,
    *,
    ephemeral: bool,
) -> None:
    if verified.signature_kind == 'provider_tee':
        signer = verified.signature.signer
        eligible = [
            report
            for report in preflight.models
            if report.signer.signing_algo == signer.signing_algo
            and report.signing_public_key
        ]
        if not ephemeral:
            eligible = eligible[:1]
        assert any(same_signer(report.signer, signer) for report in eligible)
        expected = tuple(
            report for report in preflight.models if same_signer(report.signer, signer)
        )
        assert verified.attestations == expected
    else:
        assert verified.attestation == preflight.gateway
        assert not hasattr(verified, 'attestations')
