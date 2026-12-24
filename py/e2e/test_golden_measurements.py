import asyncio
import re

import pytest

from e2e.helpers import CASES, required_env
from nearai_inference_sdk import (
    InferenceClient,
    create_default_golden_measurements_verifier,
)


@pytest.mark.asyncio
async def test_golden_measurements() -> None:
    base_url = required_env('NEARAI_BASE_URL').rstrip('/')
    case = CASES['golden_measurements']
    if base_url != case['base_url']:
        pytest.skip('The default Golden Measurements catalog covers production')
    model = case['model']
    async with (
        asyncio.timeout(180),
        InferenceClient(
            base_url=base_url,
            golden_measurements=create_default_golden_measurements_verifier(),
        ) as client,
    ):
        result = await client.verify(model)

    golden = result.golden_measurements
    assert golden is not None
    assert golden['schema_version'] == 1
    assert re.fullmatch(r'[0-9a-f]{64}', golden['digest'])
    assert golden['gateway']['boot'] == 'verified'
    assert result.models
    assert len(golden['models']) == len(result.models)
    assert all(report['boot'] == 'verified' for report in golden['models'])
