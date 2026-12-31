"""Opt-in live Responses JSON/SSE and Gateway receipt verification."""

import asyncio

import pytest

from e2e.helpers import (
    CASES,
    live_models,
    model_test_name,
    model_verification,
    required_env,
    retry_receipt,
)
from nearai_inference_sdk import InferenceClient


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'signing_algo,ohttp,entry',
    [
        pytest.param(
            c['signing_algo'],
            c['ohttp'],
            entry,
            id=f'{c["id"]}/{model_test_name(entry)}',
        )
        for c in CASES['receipts']
        for entry in live_models('responses')
        if not entry.get('amd') or c.get('amd')
    ],
)
async def test_responses(ohttp: bool, entry: dict, signing_algo: str) -> None:
    api_key = required_env('NEARAI_API_KEY')
    base_url = required_env('NEARAI_BASE_URL')
    async with (
        asyncio.timeout(180),
        InferenceClient(
            api_key,
            max_retries=2,
            base_url=base_url,
            e2ee=False,
            ohttp=ohttp,
            signing_algo=signing_algo,
            model_verification=model_verification(entry),
        ) as client,
    ):
        request = {
            'model': entry['id'],
            'input': 'Reply with the word OK.',
            'store': False,
            'max_output_tokens': 1024,
        }
        for stream in (False, True):
            if stream:
                events = await client.responses.create(**request, stream=True)
                response_id, completed = None, False
                async with events:
                    async for event in events:
                        if event.type == 'response.created':
                            response_id = event.response.id
                        if event.type == 'response.completed':
                            assert event.response.id == response_id
                            assert event.response.status == 'completed'
                            assert event.response.output
                            completed = True
                assert response_id and completed, (
                    'SSE must reach response.completed and EOF'
                )
            else:
                result = await client.responses.create(**request)
                assert result.status == 'completed'
                assert result.output
                response_id = result.id

            async with asyncio.timeout(15):
                receipt = await retry_receipt(
                    lambda response_id=response_id: client.verify_response(response_id)
                )
            assert receipt.id == response_id
            assert receipt.signature_kind == 'gateway'
            assert receipt.signature.signer.signing_algo == signing_algo
