import asyncio
import os

from nearai_inference_sdk import InferenceClient

BASE_URL = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
MODEL = os.environ.get('NEARAI_MODEL', 'Qwen/Qwen3-Embedding-0.6B')
SIGNING_ALGO = os.environ.get('NEARAI_SIGNING_ALGO', 'ed25519')
OHTTP = os.environ.get('NEARAI_OHTTP') == 'true'


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']
    async with InferenceClient(
        api_key,
        base_url=BASE_URL,
        signing_algo=SIGNING_ALGO,
        e2ee=True,
        ohttp=OHTTP,
    ) as inference_client:
        await inference_client.verify(MODEL)
        result = await inference_client.embeddings.create(
            model=MODEL,
            input=['hello', 'world'],
            encoding_format='float',
        )
        if result.id:
            verified = await inference_client.verify_response(result.id)
            print(f'Verified {verified.signature_kind} response.')
        for item in result.data:
            print(f'Embedding {item.index}: {len(item.embedding)} dimensions')


if __name__ == '__main__':
    asyncio.run(main())
