import asyncio
import os

from nearai_inference_sdk import DEFAULT_NEAR_AI_CLOUD_BASE_URL, InferenceClient
from openai import AsyncOpenAI

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'z-ai/glm-5.3-flash')


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']
    async with (
        asyncio.timeout(120),
        InferenceClient(api_key=api_key, base_url=BASE_URL) as inference_client,
        AsyncOpenAI(
            api_key=api_key,
            base_url=inference_client.base_url,
            http_client=inference_client.httpx2_client,
            max_retries=0,
        ) as api,
    ):
        await run_non_streaming_example(api, inference_client)
        await run_streaming_example(api, inference_client)


async def run_non_streaming_example(
    api: AsyncOpenAI, inference_client: InferenceClient
) -> None:
    response = await api.responses.create(
        model=MODEL,
        input='Reply with the word ok.',
        max_output_tokens=1024,
        store=False,
    )
    verified = await inference_client.verify_response(response.id)
    print(f'Verified {verified.signature_kind} response.')
    print(response.output_text)


async def run_streaming_example(
    api: AsyncOpenAI, inference_client: InferenceClient
) -> None:
    stream = await api.responses.create(
        model=MODEL,
        input='Reply with the word ok.',
        max_output_tokens=1024,
        store=False,
        stream=True,
    )
    response_id = None
    # Verify the receipt after reading the full stream.
    async with stream:
        async for event in stream:
            if event.type == 'response.created':
                response_id = event.response.id
            if event.type == 'response.output_text.delta':
                print(event.delta, end='', flush=True)
    print()
    if not response_id:
        raise RuntimeError('Stream returned no response ID')
    verified = await inference_client.verify_response(response_id)
    print(f'Verified {verified.signature_kind} streaming response.')


if __name__ == '__main__':
    asyncio.run(main())
