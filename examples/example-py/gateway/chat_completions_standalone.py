"""Verify once, then use the selected key for two direct Chat requests."""

import asyncio
import os
from dataclasses import replace

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    AttestationVerificationResult,
    InferenceOptions,
    PreflightOptions,
    create_chat_completion,
    create_pinned_tls_client,
    create_response_receipt,
    verify_deployment,
    verify_response,
)

from utils.config import required

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def run_non_streaming_example(
    options: InferenceOptions,
    deployment: AttestationVerificationResult,
) -> None:
    receipt = create_response_receipt()
    completion = await create_chat_completion(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
        options=replace(options, receipt=receipt),
    )

    verified = await verify_response(
        receipt,
        gateway=deployment.gateway,
        models=deployment.models,
        api_key=options.api_key,
        base_url=options.base_url,
        http_client=options.http_client,
    )
    print(f'Verified {verified.signature_kind} response.')
    print((completion.choices[0].message.content or '') if completion.choices else '')


async def run_streaming_example(
    options: InferenceOptions,
    deployment: AttestationVerificationResult,
) -> None:
    receipt = create_response_receipt()
    stream = await create_chat_completion(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
        stream=True,
        options=replace(options, receipt=receipt),
    )
    # Streamed text is provisional until the stream ends and the receipt verifies.
    async with stream:
        async for chunk in stream:
            if chunk.choices:
                print(chunk.choices[0].delta.content or '', end='', flush=True)
    print()

    verified = await verify_response(
        receipt,
        gateway=deployment.gateway,
        models=deployment.models,
        api_key=options.api_key,
        base_url=options.base_url,
        http_client=options.http_client,
    )
    print(f'Verified {verified.signature_kind} streaming response.')


async def main() -> None:
    api_key = required('NEARAI_API_KEY')
    deployment = await verify_deployment(
        MODEL,
        options=PreflightOptions(
            api_key=api_key,
            base_url=BASE_URL,
            e2ee=True,
            golden_measurements=True,
        ),
    )
    golden = deployment.golden_measurements
    if golden is None:
        raise RuntimeError('Missing Golden Measurements result')
    print(
        f'Verified the Gateway and {len(golden["models"])} model reports '
        f'against Golden catalog {golden["digest"]}.'
    )

    pin = deployment.gateway.tls_binding.spki_fingerprint
    if pin is None or deployment.model_key is None:
        raise RuntimeError('Missing verified Gateway TLS pin or model key')

    async with create_pinned_tls_client(pin) as pinned:
        options = InferenceOptions(
            api_key=api_key,
            base_url=BASE_URL,
            http_client=pinned,
            e2ee=True,
            model_key=deployment.model_key,
        )

        await run_non_streaming_example(options, deployment)
        await run_streaming_example(options, deployment)


if __name__ == '__main__':
    asyncio.run(main())
