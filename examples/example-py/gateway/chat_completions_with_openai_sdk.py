import asyncio
import os

from nearai_inference_sdk import InferenceClient
from openai import AsyncOpenAI

from utils.config import required, signing_algorithm

BASE_URL = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
MODEL = os.environ.get('NEARAI_MODEL', 'z-ai/glm-5.3-flash')
SIGNING_ALGO = signing_algorithm()
OHTTP = os.environ.get('NEARAI_OHTTP') == 'true'


async def run_non_streaming_example(
    openai_client: AsyncOpenAI, inference_client: InferenceClient
) -> None:
    completion = await openai_client.chat.completions.create(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
    )
    verified = await inference_client.verify_response(completion.id)
    print(f'Verified {verified.signature_kind} response.')
    print((completion.choices[0].message.content or '') if completion.choices else '')


async def run_streaming_example(
    openai_client: AsyncOpenAI, inference_client: InferenceClient
) -> None:
    stream = await openai_client.chat.completions.create(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
        stream=True,
    )
    completion_id = None
    # Verify the receipt after reading the full stream.
    async with stream:
        async for chunk in stream:
            completion_id = chunk.id or completion_id
            if chunk.choices:
                print(chunk.choices[0].delta.content or '', end='', flush=True)

    print()
    if not completion_id:
        raise RuntimeError('Stream returned no completion ID')
    verified = await inference_client.verify_response(completion_id)
    print(f'Verified {verified.signature_kind} streaming response.')


async def main() -> None:
    api_key = required('NEARAI_API_KEY')
    async with (
        InferenceClient(
            api_key=api_key,
            base_url=BASE_URL,
            signing_algo=SIGNING_ALGO,
            e2ee=True,
            ohttp=OHTTP,
        ) as inference_client,
        AsyncOpenAI(
            api_key=api_key,
            base_url=inference_client.base_url,
            http_client=inference_client.httpx2_client,
            max_retries=0,
        ) as openai_client,
    ):
        await run_non_streaming_example(openai_client, inference_client)
        await run_streaming_example(openai_client, inference_client)


if __name__ == '__main__':
    asyncio.run(main())
