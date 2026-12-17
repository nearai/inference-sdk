"""Live hosted Jev decisions, verified through their Gateway receipts."""

import asyncio

import pytest

from e2e.helpers import (
    CASES,
    decision_request,
    endpoint_models,
    required_env,
    retry_receipt,
)
from nearai_inference_sdk import (
    InferenceClient,
    SigningAlgo,
)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'signing_algo,model',
    [
        pytest.param(algo, model, id=f'{algo}/{model}')
        for algo in CASES['systemone']
        for model, _ in endpoint_models('systemone')
    ],
)
async def test_systemone(
    signing_algo: SigningAlgo,
    model: str,
) -> None:
    async with (
        asyncio.timeout(180),
        InferenceClient(
            required_env('NEARAI_API_KEY'),
            max_retries=2,
            base_url=required_env('NEARAI_BASE_URL'),
            signing_algo=signing_algo,
            e2ee=False,
        ) as client,
    ):
        request = decision_request(model)
        result = await client.system_one(**request)
        assert result.decision_id, 'Expected the X-Generation-Id receipt index'
        verified = await retry_receipt(
            lambda: client.verify_response(result.decision_id)
        )
        assert verified.id == result.decision_id
        assert verified.signature_kind == 'gateway'
        assert verified.signature.signer.signing_algo == signing_algo
        assert verified.attestation.tls_binding.kind == 'attested'
        # The provider may return a dated revision instead of the catalog alias.
        assert result.model
        assert result.usage.input_tokens is None or result.usage.input_tokens >= 0
        answers = result.answers
        assert answers['billing'].type == 'noul'
        assert answers['team'].type == 'choice'
        assert answers['urgency'].type == 'score'
        # Check the response contract, not a particular probabilistic decision.
        assert result.choices['team'].choice in request['questions']['team']['criteria']
