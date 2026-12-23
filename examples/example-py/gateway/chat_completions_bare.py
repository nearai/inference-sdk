"""Use standalone functions with a fresh receipt for each encrypted request."""

import asyncio
import os

from nearai_inference_sdk import (
    ChatCompletion,
    InferenceOptions,
    create_chat_completion,
    create_response_receipt,
    verify_response,
)

from utils.config import required, signing_algorithm

MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def run(*, stream: bool) -> None:
    receipt = create_response_receipt()
    result = await create_chat_completion(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
        stream=stream,
        options=InferenceOptions(
            api_key=required('NEARAI_API_KEY'),
            base_url=os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/'),
            signing_algo=signing_algorithm(),
            ohttp=os.environ.get('NEARAI_OHTTP') == 'true',
            e2ee=True,
            golden_measurements=True,
            receipt=receipt,
        ),
    )
    if isinstance(result, ChatCompletion):
        verified = await verify_response(receipt)
        print(f'Verified {verified.signature_kind} response.')
        print((result.choices[0].message.content or '') if result.choices else '')
        return

    async with result:
        async for chunk in result:
            if chunk.choices:
                print(chunk.choices[0].delta.content or '', end='', flush=True)
    print()
    verified = await verify_response(receipt)
    print(f'Verified {verified.signature_kind} streaming response.')


async def main() -> None:
    await run(stream=False)
    await run(stream=True)


if __name__ == '__main__':
    asyncio.run(main())
