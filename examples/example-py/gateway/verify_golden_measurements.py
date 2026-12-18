import asyncio
import os

from nearai_inference_sdk import (
    InferenceClient,
    create_default_golden_measurements_verifier,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
MODEL = os.environ.get('NEARAI_MODEL', 'z-ai/glm-5.3-flash')


async def main() -> None:
    async with InferenceClient(
        base_url=BASE_URL,
        golden_measurements=create_default_golden_measurements_verifier(),
    ) as client:
        result = await client.verify(MODEL)
        print(result.golden_measurements)


if __name__ == '__main__':
    asyncio.run(main())
