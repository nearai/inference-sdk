import asyncio

import pytest

from e2e.helpers import CASES, required_env, retry_receipt, selected_models
from nearai_inference_sdk import InferenceClient, SigningAlgo


@pytest.mark.asyncio
@pytest.mark.parametrize('model', selected_models('embeddings', 'near'))
@pytest.mark.parametrize(
    'signing_algo,e2ee,signature_kind',
    [
        pytest.param(c['signing_algo'], c['e2ee'], c['signature_kind'], id=c['id'])
        for c in CASES['embeddings']
    ],
)
async def test_embeddings(
    model: str, signing_algo: SigningAlgo, e2ee: bool, signature_kind: str
) -> None:
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
            base_url=required_env('NEARAI_BASE_URL'),
            signing_algo=signing_algo,
            e2ee=e2ee,
        ) as client,
    ):
        result = await client.embeddings.create(model=model, input=['hello', 'world'])
        assert sorted(item.index for item in result.data) == [0, 1]
        assert all(item.embedding for item in result.data)
        assert result.id
        receipt = await retry_receipt(lambda: client.verify_response(result.id))
        assert receipt.id == result.id
        assert receipt.signature_kind == signature_kind
        assert receipt.signature.signer.signing_algo == signing_algo
