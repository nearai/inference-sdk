import asyncio
import os

from nearai_inference_sdk import InferenceClient

from utils.config import required, signing_algorithm


async def main() -> None:
    async with InferenceClient(
        required('NEARAI_API_KEY'),
        base_url=os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/'),
        signing_algo=signing_algorithm(),
        e2ee=True,
        ohttp=os.environ.get('NEARAI_OHTTP') == 'true',
    ) as client:
        result = await client.embeddings.create(
            model=os.environ.get('NEARAI_MODEL', 'Qwen/Qwen3-Embedding-0.6B'),
            input=['hello', 'world'],
            encoding_format='float',
        )
        # Some providers return an embedding list without a receipt ID.
        receipt_id = getattr(result, 'id', None)
        if receipt_id is not None:
            if not isinstance(receipt_id, str) or not receipt_id:
                raise RuntimeError('Invalid embedding receipt ID')
            await client.verify_response(receipt_id)
        for item in result.data:
            print(f'Embedding {item.index} has {len(item.embedding)} dimensions.')


if __name__ == '__main__':
    asyncio.run(main())
