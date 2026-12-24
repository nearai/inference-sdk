import asyncio
import os
from dataclasses import dataclass

import httpx
from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    E2eeModelKey,
    SigningAlgo,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
    create_pinned_tls_client,
    fetch_completion_signature,
    fetch_gateway_attestation,
    fetch_model_attestations,
    find_model_attestations_for_signature,
    prepare_e2ee_chat_request,
    verify_gateway_attestation,
    verify_gateway_response,
    verify_golden_measurements,
    verify_model_attestation,
    verify_model_response,
)

from utils.chat_output import RecordingStream, read_chat_json, read_stream
from utils.config import required, signing_algorithm

BASE_URL = (
    os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL).rstrip('/') + '/'
)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


@dataclass
class Completion:
    id: str
    request_body: bytes
    response_body: bytes
    text: str | None


async def fetch_and_verify_models(
    client: httpx.AsyncClient, api_key: str, signing_algo: SigningAlgo
) -> list[VerifiedModelAttestation]:
    fetched = await fetch_model_attestations(
        MODEL,
        signing_algo=signing_algo,
        api_key=api_key,
        base_url=BASE_URL,
        http_client=client,
    )
    if not fetched.attestations:
        raise RuntimeError('Gateway returned no model attestations')

    # Each report must match the nonce generated for this request.
    verified = await asyncio.gather(
        *(
            verify_model_attestation(report, fetched.client_binding)
            for report in fetched.attestations
        )
    )
    print(f'Verified {len(verified)} model attestations.')
    return verified


def select_encryption_key(
    attestations: list[VerifiedModelAttestation],
    signing_algo: SigningAlgo,
) -> tuple[VerifiedModelAttestation, E2eeModelKey]:
    # Retain the selected report to check the signer's identity after inference.
    for report in attestations:
        if report.signer.signing_algo == signing_algo and report.signing_public_key:
            return report, E2eeModelKey(
                signing_algo=report.signer.signing_algo,
                public_key=report.signing_public_key,
            )
    raise RuntimeError('No verified model public key is available for E2EE')


async def send_completion(
    client: httpx.AsyncClient, api_key: str, model_key: E2eeModelKey, *, stream: bool
) -> Completion:
    request = httpx.Request(
        'POST',
        BASE_URL + 'chat/completions',
        headers={'Authorization': f'Bearer {api_key}', 'Accept-Encoding': 'identity'},
        json={
            'model': MODEL,
            'messages': [{'role': 'user', 'content': 'Reply with the word ok.'}],
            'max_completion_tokens': 1024,
            'stream': stream,
        },
    )
    # E2EE v4 encrypts the JSON payload and creates a fresh response key.
    prepared = await prepare_e2ee_chat_request(request, model_key)
    # Retain the exact encrypted request and response bytes for verification.
    request_body = prepared.request.content
    response = await client.send(prepared.request, stream=True)
    recording = RecordingStream(response)
    response = httpx.Response(
        response.status_code,
        headers={'Content-Type': response.headers.get('content-type', '')},
        stream=recording,
        request=prepared.request,
    )
    try:
        if response.status_code != 200:
            raise RuntimeError(f'Chat request failed ({response.status_code})')
        decrypted = await prepared.decrypt_response(response)
        try:
            if stream:
                completion_id = await read_stream(decrypted)
                text = None
            else:
                completion_id, text = read_chat_json(await decrypted.aread())
        finally:
            await decrypted.aclose()
    finally:
        await response.aclose()
    return Completion(
        completion_id,
        request_body,
        b''.join(recording.chunks),
        text,
    )


async def verify_response(
    client: httpx.AsyncClient,
    api_key: str,
    completion: Completion,
    signing_algo: SigningAlgo,
    gateway: VerifiedGatewayAttestation,
    model_attestations: list[VerifiedModelAttestation],
    selected_model_attestation: VerifiedModelAttestation,
) -> None:
    signature = await fetch_completion_signature(
        completion.id,
        signing_algo=signing_algo,
        api_key=api_key,
        base_url=BASE_URL,
        http_client=client,
    )
    if signature.kind == 'provider_tee':
        verify_model_response(
            completion.request_body,
            completion.response_body,
            signature,
            selected_model_attestation,
        )
        matching_attestations = find_model_attestations_for_signature(
            model_attestations, signature
        )
        print(
            'Verified model response signature '
            f'({len(matching_attestations)} matching reports).'
        )
    else:
        # A Gateway signature authenticates the bytes returned by the Gateway.
        # It cannot identify which model deployment produced them.
        verify_gateway_response(
            completion.request_body, completion.response_body, signature, gateway
        )
        print('Verified Gateway response signature.')
    if completion.text is not None:
        print(completion.text)


async def main() -> None:
    api_key = required('NEARAI_API_KEY')
    signing_algo = signing_algorithm()
    # Authenticate the Gateway's TLS peer before sending credentials.
    report = await fetch_gateway_attestation(
        base_url=BASE_URL, signing_algo=signing_algo
    )
    gateway = await verify_gateway_attestation(
        report.attestation, report.client_binding
    )
    binding = gateway.tls_binding
    if binding.kind != 'attested' or binding.spki_fingerprint is None:
        raise RuntimeError('Expected TLS-bound Gateway evidence')
    print('Gateway attestation verified.')

    # Pin all model, Chat, and signature requests to the verified Gateway key.
    async with create_pinned_tls_client(binding.spki_fingerprint) as client:
        models = await fetch_and_verify_models(client, api_key, signing_algo)
        await verify_golden_measurements(gateway, models)
        print('Golden measurements verified.')
        selected, model_key = select_encryption_key(models, signing_algo)

        # Display JSON after verification. Streaming displays text as it arrives,
        # so the signature can only be checked after the entire stream is read.
        for stream in (False, True):
            completion = await send_completion(
                client, api_key, model_key, stream=stream
            )
            await verify_response(
                client, api_key, completion, signing_algo, gateway, models, selected
            )


if __name__ == '__main__':
    asyncio.run(main())
