import asyncio

import pytest

from e2e.helpers import required_env, retry_receipt, selected_models
from nearai_inference_sdk import InferenceClient


@pytest.mark.asyncio
@pytest.mark.parametrize('model', selected_models('images', 'near'))
async def test_images(model: str) -> None:
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
            base_url=required_env('NEARAI_BASE_URL'),
            e2ee=True,
        ) as client,
    ):
        result = await client.images.generate(
            model=model, prompt='A small sailboat on a calm lake'
        )
        assert len(result.data) == 1
        assert result.id
        receipt = await retry_receipt(lambda: client.verify_response(result.id))
        assert receipt.id == result.id
        assert receipt.signature_kind == 'provider_tee'
        assert receipt.signature.signer.signing_algo == 'ed25519'
