import asyncio
import os
import sys

from nearai_inference_sdk import InferenceClient

from utils.config import required

BASE_URL = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    chat = '--chat' in sys.argv[1:]
    async with InferenceClient(
        api_key=required('NEARAI_API_KEY') if chat else None,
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
