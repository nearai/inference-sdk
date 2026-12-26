"""Opt-in live Embeddings request."""

import asyncio

import pytest

from e2e.helpers import endpoint_models, required_env
from nearai_inference_sdk import InferenceClient


@pytest.mark.asyncio
@pytest.mark.parametrize('model', [model for model, _ in endpoint_models('embeddings')])
async def test_embeddings(model: str) -> None:
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
            base_url=required_env('NEARAI_BASE_URL'),
            max_retries=2,
            signing_algo='ed25519',
            e2ee=False,
            ohttp=False,
        ) as client,
    ):
        result = await client.embeddings.create(
            model=model, input='hello', encoding_format='float'
        )
        assert result.id.strip()
        assert len(result.data) == 1
        assert result.data[0].embedding
