import asyncio
import os
import sys

from nearai_inference_sdk import DEFAULT_NEAR_AI_CLOUD_BASE_URL, InferenceClient

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    chat = '--chat' in sys.argv[1:]
    api_key = os.environ['NEARAI_API_KEY'] if chat else None
    async with InferenceClient(
        api_key=api_key,
        base_url=BASE_URL,
        golden_measurements=True,
    ) as client:
        result = await client.verify_deployment(MODEL)
        if result.golden_measurements is None:
            raise RuntimeError('Missing Golden Measurements result')
        print(result.golden_measurements)
        if not chat:
            return

        completion = await client.chat.completions.create(
            model=MODEL,
            messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
            max_completion_tokens=1024,
        )
        verified = await client.verify_response(completion.id)
        print(f'Verified {verified.signature_kind} response.')
        print(
            (completion.choices[0].message.content or '') if completion.choices else ''
        )


if __name__ == '__main__':
    asyncio.run(main())
