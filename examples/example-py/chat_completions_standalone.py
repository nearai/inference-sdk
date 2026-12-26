import asyncio
import os

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    ChatCompletionOptions,
    VerifyDeploymentOptions,
    create_chat_completion,
    create_pinned_tls_client,
    create_response_receipt,
    verify_deployment,
    verify_response,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']

    # 1. Verify the deployment

    deployment = await verify_deployment(
        MODEL,
        options=VerifyDeploymentOptions(base_url=BASE_URL, golden_measurements=True),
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

    # 2. Send an encrypted Chat request

    # Pin both inference and signature lookups to the verified Gateway.
    async with create_pinned_tls_client(pin) as pinned:
        receipt = create_response_receipt()
        options = ChatCompletionOptions(
            api_key=api_key,
            base_url=BASE_URL,
            http_client=pinned,
            model_key=deployment.model_key,
            e2ee=True,
            receipt=receipt,
        )
        completion = await create_chat_completion(
            model=MODEL,
            messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
            max_completion_tokens=1024,
            options=options,
        )

        # 3. Verify the response signature

        verified = await verify_response(
            receipt,
            gateway=deployment.gateway,
            models=deployment.models,
            api_key=api_key,
            base_url=BASE_URL,
            http_client=pinned,
        )

        print(f'Verified {verified.signature_kind} response.')
        print(
            (completion.choices[0].message.content or '') if completion.choices else ''
        )


if __name__ == '__main__':
    asyncio.run(main())
