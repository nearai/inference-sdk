"""Live Gateway tests. Run explicitly with uv run pytest e2e."""

import asyncio
import json
import os
from pathlib import Path

import openai.resources.chat
import pytest

from e2e.helpers import required_env, retry_receipt, same_signer
from nearai_inference_sdk import (
    AttestationClient,
    AttestationVerificationResult,
    E2eeVersion,
    InferenceClient,
    ModelAttestationPolicy,
    ModelVerificationOptions,
    SigningAlgo,
    VerificationError,
    VerifiedCompletionResult,
    create_pinned_tls_client,
    find_model_attestations_for_signature,
    verify_gateway_attestation,
    verify_gateway_response,
    verify_model_attestation,
    verify_model_response,
)


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if 'model' not in metafunc.fixturenames:
        return
    if metafunc.config.option.collectonly and 'NEARAI_E2E_MODELS' not in os.environ:
        # Offline collection uses the same fixed catalog as the live selector.
        catalog = Path(__file__).resolve().parents[2] / 'e2e' / 'models.json'
        models = [
            m for m in json.loads(catalog.read_text()) if 'chat' in m['endpoints']
        ]
    else:
        selected = json.loads(required_env('NEARAI_E2E_MODELS'))
        models = [m for m in selected if m['endpoint'] == 'chat']

    if 'first_near' in metafunc.fixturenames:
        near = [m['id'] for m in models if m['provider'] == 'near']
        metafunc.parametrize(
            ('model', 'first_near'),
            [
                pytest.param(model, index == 0, id=model)
                for index, model in enumerate(near)
            ],
        )
    elif 'stream' in metafunc.fixturenames:
        metafunc.parametrize(
            ('model', 'provider', 'stream'),
            [
                pytest.param(
                    m['id'],
                    m['provider'],
                    stream,
                    id=f'{m["id"]}-{"sse" if stream else "json"}',
                )
                for m in models
                for stream in chat_stream_modes(m['provider'])
            ],
        )
    else:
        metafunc.parametrize(
            ('model', 'provider'),
            [
                pytest.param(m['id'], m['provider'], id=m['id'])
                for m in models
                if m['provider'] != 'near'
            ],
        )


def chat_stream_modes(provider: str) -> tuple[bool, ...]:
    return (False,) if provider == 'chutes' else (False, True)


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
    model: str,
    first_near: bool,
    e2ee: bool,
    signing_algo: SigningAlgo,
    ohttp: bool,
    e2ee_version: E2eeVersion,
    official: bool,
) -> None:
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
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
                first_near
                and e2ee
                and signing_algo == 'ed25519'
                and not (official or ohttp)
            ):
                assert receipt.signature_kind == 'provider_tee'


@pytest.mark.asyncio
@pytest.mark.parametrize('official', [False, True])
async def test_inference_client_verifies_gateway_only_receipts(
    model: str, provider: str, official: bool
) -> None:
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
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
        for stream in chat_stream_modes(provider):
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


@pytest.mark.asyncio
@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
async def test_gateway_chat_receipt(
    model: str, provider: str, signing_algo: SigningAlgo, stream: bool
) -> None:
    async with asyncio.timeout(180):
        await verify_chat(model, provider, signing_algo, stream)


async def verify_chat(
    model: str, provider: str, signing_algo: SigningAlgo, stream: bool
) -> None:
    base_url = required_env('NEARAI_BASE_URL').rstrip('/') + '/'
    api_key = required_env('NEARAI_API_KEY')
    bootstrap_client = AttestationClient(api_key, base_url=base_url)

    # Only NEAR model evidence uses this SDK's model verification path.
    fetched_gateway = await bootstrap_client.fetch_gateway_attestation(
        signing_algo=signing_algo,
    )
    gateway = await verify_gateway_attestation(
        fetched_gateway.attestation,
        fetched_gateway.client_binding,
    )
    assert gateway.tls_binding.kind == 'attested'

    # Pin model evidence, Chat, and signatures to the verified Gateway.
    async with create_pinned_tls_client(
        gateway.tls_binding.spki_fingerprint
    ) as pinned_tls_client:
        attestation_client = AttestationClient(
            api_key, base_url=base_url, http_client=pinned_tls_client
        )
        model_attestations = []
        if provider == 'near':
            fetched_model_attestations = (
                await attestation_client.fetch_model_attestations(
                    model,
                    signing_algo=signing_algo,
                )
            )
            assert fetched_model_attestations.attestations, (
                'Expected NEAR model evidence'
            )
            for attestation in fetched_model_attestations.attestations:
                model_attestation = await verify_model_attestation(
                    attestation,
                    fetched_model_attestations.client_binding,
                    policy=ModelAttestationPolicy(gpu_evidence='required'),
                )
                model_attestations.append(model_attestation)

        selected_attestation = next(
            (
                report
                for report in model_attestations
                if report.signer.signing_algo == signing_algo
                and report.signing_public_key
            ),
            None,
        )
        if provider == 'near':
            assert selected_attestation is not None

        request_body = json.dumps(
            {
                'model': model,
                'messages': [
                    {'role': 'user', 'content': 'Reply with the single word OK.'}
                ],
                # Reasoning tokens share this budget; leave room for a visible answer.
                'max_completion_tokens': 1024,
                'stream': stream,
            },
            separators=(',', ':'),
        ).encode()
        headers = {
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json',
            'Accept-Encoding': 'identity',
            'x-no-aliasing': 'true',
        }
        if selected_attestation is not None:
            headers['X-Model-Pub-Key'] = selected_attestation.signing_public_key
        response = await pinned_tls_client.post(
            base_url + 'chat/completions', content=request_body, headers=headers
        )
        assert response.status_code == 200, f'Chat returned HTTP {response.status_code}'
        response_body = response.content

        completion_id = read_completion_id(response_body, stream)
        signature = await retry_receipt(
            lambda: attestation_client.fetch_completion_signature(
                completion_id, signing_algo=signing_algo
            )
        )
        assert signature.signer.signing_algo == signing_algo
        if provider != 'near':
            assert signature.kind == 'gateway'
        # Keep original wire bytes. Even appended whitespace must invalidate them.
        altered = response_body + b' '
        if signature.kind == 'provider_tee':
            assert selected_attestation is not None
            verify_model_response(
                request_body, response_body, signature, selected_attestation
            )
            matching_attestations = find_model_attestations_for_signature(
                model_attestations, signature
            )
            assert matching_attestations == tuple(
                report
                for report in model_attestations
                if same_signer(report.signer, selected_attestation.signer)
            )
            with pytest.raises(VerificationError):
                verify_model_response(
                    request_body, altered, signature, selected_attestation
                )
        else:
            verify_gateway_response(request_body, response_body, signature, gateway)
            with pytest.raises(VerificationError):
                verify_gateway_response(request_body, altered, signature, gateway)


def read_completion_id(response_body: bytes, stream: bool) -> str:
    if not stream:
        completion = json.loads(response_body)
        assert isinstance(completion['id'], str) and completion['id']
        assert completion['choices'][0]['finish_reason'] == 'stop'
        assert completion['choices'][0]['message']['content'].strip(), (
            'Expected non-empty Chat content'
        )
        return completion['id']

    events = []
    text = response_body.decode().replace('\r\n', '\n').replace('\r', '\n')
    for record in text.split('\n\n')[:-1]:
        data = '\n'.join(
            '' if line == 'data' else line[5:].removeprefix(' ')
            for line in record.split('\n')
            if line == 'data' or line.startswith('data:')
        )
        if data:
            events.append(data)
    assert events and events[-1] == '[DONE]', 'Expected a complete SSE response'
    chunks = [json.loads(event) for event in events if event != '[DONE]']
    completion_id = chunks[0]['id']
    assert isinstance(completion_id, str) and completion_id
    assert all(chunk['id'] == completion_id for chunk in chunks)
    finish_reasons = [
        choice['finish_reason']
        for chunk in chunks
        for choice in chunk.get('choices', [])
        if choice.get('finish_reason') is not None
    ]
    assert finish_reasons and finish_reasons[-1] == 'stop', (
        'SSE must complete without truncation'
    )
    content = ''.join(
        choice.get('delta', {}).get('content') or ''
        for chunk in chunks
        for choice in chunk.get('choices', [])
    )
    assert content.strip(), 'Expected non-empty Chat content'
    return completion_id
