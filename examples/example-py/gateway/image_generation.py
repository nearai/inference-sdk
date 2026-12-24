import asyncio
import os

from nearai_inference_sdk import InferenceClient

BASE_URL = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
MODEL = os.environ.get('NEARAI_MODEL', 'black-forest-labs/FLUX.2-klein-4B')
SIGNING_ALGO = os.environ.get('NEARAI_SIGNING_ALGO', 'ed25519')
OHTTP = os.environ.get('NEARAI_OHTTP') == 'true'


async def main() -> None:
    if SIGNING_ALGO not in ('ed25519', 'ecdsa'):
        raise ValueError('NEARAI_SIGNING_ALGO must be ed25519 or ecdsa')
    async with InferenceClient(
        os.environ['NEARAI_API_KEY'],
        base_url=BASE_URL,
        signing_algo=SIGNING_ALGO,
        e2ee=True,
        e2ee_version=4,
        ohttp=OHTTP,
    ) as client:
        result = await client.images.generate(
            model=MODEL,
            prompt='A small sailboat on a calm lake',
        )
        if receipt_id := getattr(result, 'id', None):
            verified = await client.verify_response(receipt_id)
            print(f'Verified {verified.signature_kind} response.')
        print(f'Generated images: {len(result.data or [])}')


if __name__ == '__main__':
    asyncio.run(main())
