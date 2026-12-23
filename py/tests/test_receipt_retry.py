from unittest.mock import AsyncMock

import pytest

from e2e import helpers
from nearai_inference_sdk.utils.errors import api_failure, verification_failure


@pytest.fixture(autouse=True)
def skip_delays(monkeypatch):
    monkeypatch.setattr(helpers.asyncio, 'sleep', AsyncMock())


async def test_pending_receipt_recovers():
    pending = api_failure('api.completion_signature_unavailable')
    lookup = AsyncMock(side_effect=[pending, pending, 'verified'])
    assert await helpers.retry_receipt(lookup) == 'verified'
    assert lookup.await_count == 3


@pytest.mark.parametrize(
    'error,attempts',
    [
        (api_failure('api.completion_signature_unavailable'), 5),
        (
            api_failure(
                'api.http_status',
                details={'resource': 'completion_signature', 'status': 404},
                retryable=True,
            ),
            1,
        ),
        (verification_failure('signature.payload_mismatch'), 1),
    ],
    ids=['pending', 'missing', 'invalid-signature'],
)
async def test_receipt_retry_stops_and_preserves_error(error, attempts):
    lookup = AsyncMock(side_effect=error)
    with pytest.raises(type(error)) as caught:
        await helpers.retry_receipt(lookup)
    assert caught.value.failure == error.failure
    assert lookup.await_count == attempts
