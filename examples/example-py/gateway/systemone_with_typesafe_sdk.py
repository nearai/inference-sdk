"""Use the TypeSafe SDK through NEAR's verified transport."""

import asyncio
import os

from typesafe_sdk import Choice, Noul, Score

from utils.config import required, signing_algorithm
from utils.systemone import receipt_id, verified_systemone_clients


async def main() -> None:
    api_key = required('NEARAI_API_KEY')
    base_url = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
    model = required('NEARAI_MODEL')
    signing_algo = signing_algorithm()
    async with (
        asyncio.timeout(120),
        verified_systemone_clients(
            api_key,
            base_url=base_url,
            signing_algo=signing_algo,
        ) as (inference, typesafe),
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
        verified = await inference.verify_response(receipt_id(result.raw_http_response))
        print(f'Verified {verified.signature_kind} receipt {verified.id}.')
        print(result.model_dump_json(include={'answers', 'usage'}, indent=2))


if __name__ == '__main__':
    asyncio.run(main())
