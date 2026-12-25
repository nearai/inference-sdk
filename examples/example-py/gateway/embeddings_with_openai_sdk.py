import asyncio
import os

from nearai_inference_sdk import InferenceClient
from openai import AsyncOpenAI

BASE_URL = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
MODEL = os.environ.get('NEARAI_MODEL', 'Qwen/Qwen3-Embedding-0.6B')
SIGNING_ALGO = os.environ.get('NEARAI_SIGNING_ALGO', 'ed25519')
OHTTP = os.environ.get('NEARAI_OHTTP') == 'true'


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']
    async with (
        InferenceClient(
            api_key,
            base_url=BASE_URL,
            signing_algo=SIGNING_ALGO,
            e2ee=True,
            ohttp=OHTTP,
        ) as inference_client,
        AsyncOpenAI(
            api_key=api_key,
            base_url=BASE_URL,
            http_client=inference_client.http_client,
            max_retries=0,
        ) as openai_client,
    ):
        result = await openai_client.embeddings.create(
            model=MODEL,
            input=['hello', 'world'],
            encoding_format='float',
        )
        if receipt_id := getattr(result, 'id', None):
            await inference_client.verify_response(receipt_id)
        for item in result.data:
            print(f'Embedding {item.index}: {len(item.embedding)} dimensions')


if __name__ == '__main__':
    asyncio.run(main())
