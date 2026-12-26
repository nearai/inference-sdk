"""Client and standalone requests share the same batch receipt rules."""

import json
from pathlib import Path

import httpx
import pytest

import nearai_inference_sdk as sdk

CASES = Path(__file__).parents[2] / 'test-fixtures' / 'inference-batches.json'


@pytest.mark.parametrize(
    'case',
    json.loads(CASES.read_text()),
    ids=lambda case: case['path'] + '/' + case['name'],
)
async def test_batch_receipt(case):
    requests = []

    def handle(request):
        requests.append(request.url.path)
        headers = {'Inference-Id': case['header']} if 'header' in case else {}
        return httpx.Response(200, json=case['body'], headers=headers)

    receipt = sdk.create_response_receipt()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as transport:
        options = {
            'http_client': transport,
            'signing_algo': case['algorithm'],
            'receipt': receipt,
        }
        if case['path'] == 'embeddings':
            call = sdk.create_embedding(
                model='vendor/model',
                input='hello',
                encoding_format='float',
                options=sdk.EmbeddingOptions(**options),
            )
        else:
            call = sdk.generate_image(
                model='vendor/model',
                prompt='a sailboat',
                options=sdk.ImageGenerationOptions(**options),
            )
        if 'expected' in case:
            assert (await call).id == receipt.id == case['expected']
        else:
            with pytest.raises(Exception) as raised:
                await call
            assert (
                sdk.get_sdk_error(raised.value).failure.code == 'api.invalid_response'
            )
            with pytest.raises(sdk.ApiError, match='api.completion_not_found'):
                _ = receipt.id
    assert requests == ['/v1/' + case['path']]
