import asyncio
import os

from nearai_inference_sdk import DEFAULT_NEAR_AI_CLOUD_BASE_URL, InferenceClient

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'z-ai/glm-5.3-flash')


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']
    async with InferenceClient(
        api_key=api_key, base_url=BASE_URL, e2ee=True
    ) as inference_client:
        # Both Chat requests reuse this deployment check.
        await inference_client.verify_deployment(MODEL)
        await run_non_streaming_example(inference_client)
        await run_streaming_example(inference_client)


async def run_non_streaming_example(inference_client: InferenceClient) -> None:
    completion = await inference_client.chat.completions.create(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
    )
    verified = await inference_client.verify_response(completion.id)
    print(f'Verified {verified.signature_kind} response.')
    print((completion.choices[0].message.content or '') if completion.choices else '')


async def run_streaming_example(inference_client: InferenceClient) -> None:
    stream = await inference_client.chat.completions.create(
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


if __name__ == '__main__':
    asyncio.run(main())
