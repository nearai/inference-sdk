import asyncio
import os

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    InferenceOptions,
    create_chat_completion,
    create_response_receipt,
    verify_deployment,
    verify_response,
)

from utils.config import required, signing_algorithm

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    options = InferenceOptions(
        api_key=required('NEARAI_API_KEY'),
        base_url=BASE_URL,
        signing_algo=signing_algorithm(),
        ohttp=os.environ.get('NEARAI_OHTTP') == 'true',
        e2ee=True,
        golden_measurements=True,
    )

    deployment = await verify_deployment(MODEL, options=options)
    golden = deployment.golden_measurements
    if golden is None:
        raise RuntimeError('Missing Golden Measurements result')
    print(
        f'Verified the Gateway and {len(golden["models"])} model reports '
        f'against Golden catalog {golden["digest"]}.'
    )

    # Each standalone Chat request verifies the deployment again.
    options.receipt = create_response_receipt()
    completion = await create_chat_completion(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
        options=options,
    )
    verified = await verify_response(options.receipt)
    print(f'Verified {verified.signature_kind} response.')
    print((completion.choices[0].message.content or '') if completion.choices else '')

    options.receipt = create_response_receipt()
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
    verified = await verify_response(options.receipt)
    print(f'Verified {verified.signature_kind} streaming response.')


if __name__ == '__main__':
    asyncio.run(main())
