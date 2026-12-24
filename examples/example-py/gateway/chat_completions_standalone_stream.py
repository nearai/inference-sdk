"""Stream a standalone Chat completion and verify the full response."""

import asyncio
import os
from contextlib import AsyncExitStack

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    InferenceOptions,
    PreflightOptions,
    create_chat_completion,
    create_ohttp_client,
    create_pinned_tls_client,
    create_response_receipt,
    verify_deployment,
    verify_response,
)

from utils.config import required, signing_algorithm

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    api_key = required('NEARAI_API_KEY')
    ohttp = os.environ.get('NEARAI_OHTTP') == 'true'
    deployment = await verify_deployment(
        MODEL,
        options=PreflightOptions(
            api_key=api_key,
            base_url=BASE_URL,
            signing_algo=signing_algorithm(),
            e2ee=True,
            ohttp=ohttp,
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

    async with AsyncExitStack() as stack:
        pinned = await stack.enter_async_context(create_pinned_tls_client(pin))
        transport = pinned
        if ohttp:
            if deployment.ohttp_key_config is None:
                raise RuntimeError('Missing verified OHTTP key configuration')
            transport = await stack.enter_async_context(
                create_ohttp_client(
                    deployment.ohttp_key_config, base_url=BASE_URL, http_client=pinned
                )
            )

        receipt = create_response_receipt()
        options = InferenceOptions(
            api_key=api_key,
            base_url=BASE_URL,
            http_client=transport,
            e2ee=True,
            model_key=deployment.model_key,
            receipt=receipt,
        )

        stream = await create_chat_completion(
            model=MODEL,
            messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
            max_completion_tokens=1024,
            stream=True,
            options=options,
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
            api_key=api_key,
            base_url=BASE_URL,
            http_client=pinned,
        )
        print(f'Verified {verified.signature_kind} streaming response.')


if __name__ == '__main__':
    asyncio.run(main())
