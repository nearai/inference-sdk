import asyncio
import os

from nearai_inference_sdk import DEFAULT_NEAR_AI_CLOUD_BASE_URL, InferenceClient

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'black-forest-labs/FLUX.2-klein-4B')


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']
    async with InferenceClient(api_key=api_key, base_url=BASE_URL, e2ee=True) as client:
        result = await client.images.generate(
            model=MODEL, prompt='A small sailboat on a calm lake'
        )
        await client.verify_response(result.id)
        print(f'Generated images: {len(result.data or [])}')


if __name__ == '__main__':
    asyncio.run(main())
