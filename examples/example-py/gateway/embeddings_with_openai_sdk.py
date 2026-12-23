import asyncio
import os

from nearai_inference_sdk import InferenceClient
from openai import AsyncOpenAI

from utils.config import required, signing_algorithm


async def main() -> None:
    api_key = required('NEARAI_API_KEY')
    async with (
        InferenceClient(
            api_key,
            base_url=os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/'),
            signing_algo=signing_algorithm(),
            e2ee=True,
            ohttp=os.environ.get('NEARAI_OHTTP') == 'true',
        ) as client,
        AsyncOpenAI(
            api_key=api_key,
            base_url=client.base_url,
            http_client=client.httpx2_client,
            max_retries=0,
        ) as openai,
    ):
        result = await openai.embeddings.create(
            model=os.environ.get('NEARAI_MODEL', 'Qwen/Qwen3-Embedding-0.6B'),
            input=['hello', 'world'],
            encoding_format='float',
        )
        receipt_id = getattr(result, 'id', None)
        if receipt_id is not None:
            if not isinstance(receipt_id, str) or not receipt_id:
                raise RuntimeError('Invalid embedding receipt ID')
            await client.verify_response(receipt_id)
        for item in result.data:
            print(f'Embedding {item.index} has {len(item.embedding)} dimensions.')


if __name__ == '__main__':
    asyncio.run(main())
