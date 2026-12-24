"""Use the TypeSafe SDK through NEAR's verified transport."""

import asyncio
import os
from urllib.parse import urljoin, urlsplit

from nearai_inference_sdk import InferenceClient
from typesafe_sdk import AsyncTypeSafeClient, Choice, Noul, RetryPolicy, Score

from utils.config import required


async def main() -> None:
    api_key = required('NEARAI_API_KEY')
    base_url = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
    model = required('NEARAI_MODEL')
    if not urlsplit(base_url).path.rstrip('/').endswith('/v1'):
        raise ValueError(
            'The System One example requires a NEAR base URL ending in /v1/.'
        )

    async with (
        asyncio.timeout(120),
        InferenceClient(api_key, base_url=base_url) as inference,
        AsyncTypeSafeClient(
            api_key=api_key,
            base_url=urljoin(inference.base_url, '../'),
            http_client=inference.httpx2_client,
            compression=False,
            retry=RetryPolicy(max_retries=0),
            timeout=120,
        ) as typesafe,
    ):
        result = await typesafe.system_one(
            model=model,
            state={'message': 'I was charged twice for my subscription. Please help.'},
            questions={
                'billing': Noul(instructions='Is this about billing?'),
                'team': Choice(
                    instructions='Which team should handle this?',
                    criteria={
                        'billing': 'Payments and subscriptions',
                        'support': 'Technical issues',
                    },
                ),
                'urgency': Score(
                    instructions='How urgent is this request?',
                    criteria=['Routine', 'Needs prompt attention', 'Critical'],
                ),
            },
        )
        receipt_id = result.raw_http_response.headers.get('x-generation-id')
        if not receipt_id:
            raise ValueError('Missing System One receipt ID.')
        verified = await inference.verify_response(receipt_id)
        print(f'Verified {verified.signature_kind} receipt {verified.id}.')
        print(result.model_dump_json(include={'answers', 'usage'}, indent=2))


if __name__ == '__main__':
    asyncio.run(main())
