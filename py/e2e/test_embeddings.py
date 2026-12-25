import asyncio

import pytest

from e2e.helpers import required_env, retry_receipt, selected_models
from nearai_inference_sdk import InferenceClient


@pytest.mark.asyncio
@pytest.mark.parametrize('model', selected_models('embeddings', 'near'))
async def test_embeddings(model: str) -> None:
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
            base_url=required_env('NEARAI_BASE_URL'),
            e2ee=True,
            signing_algo='ml-dsa-65',
        ) as client,
    ):
        result = await client.embeddings.create(model=model, input=['hello', 'world'])
        assert len(result.data) == 2
        assert all(item.embedding for item in result.data)
        assert result.id
        receipt = await retry_receipt(lambda: client.verify_response(result.id))
        assert receipt.id == result.id
        assert receipt.signature_kind == 'provider_tee'
        assert receipt.signature.signer.signing_algo == 'ml-dsa-65'
