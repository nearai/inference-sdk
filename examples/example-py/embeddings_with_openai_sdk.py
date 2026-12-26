import asyncio
import os
from typing import cast

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    CreateEmbeddingResponse,
    InferenceClient,
)
from openai import AsyncOpenAI

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'Qwen/Qwen3-Embedding-0.6B')


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']
    async with (
        InferenceClient(
            api_key=api_key, base_url=BASE_URL, signing_algo='ml-dsa-65', e2ee=True
        ) as client,
        AsyncOpenAI(
            api_key=api_key,
            base_url=client.base_url,
            http_client=client.httpx2_client,
            max_retries=0,
        ) as openai,
    ):
        result = cast(
            CreateEmbeddingResponse,
            await openai.embeddings.create(
                model=MODEL,
                input=['hello', 'world'],
                encoding_format='float',
            ),
        )
        await client.verify_response(result.id)
        for item in result.data:
            print(f'Embedding {item.index} has {len(item.embedding)} dimensions.')


if __name__ == '__main__':
    asyncio.run(main())
