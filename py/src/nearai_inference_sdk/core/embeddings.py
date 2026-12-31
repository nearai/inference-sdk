"""Validate embeddings before recording a response for verification."""

import math
from typing import Any

from ..utils.errors import ApiError, api_failure


def _valid_embedding(item: Any) -> bool:
    value = item.get('embedding') if isinstance(item, dict) else None
    if isinstance(value, str):
        return bool(value.strip())
    return (
        isinstance(value, list)
        and bool(value)
        and all(
            type(n) is int or (type(n) is float and math.isfinite(n)) for n in value
        )
    )


def embedding_receipt_id(result: Any, *, gateway_id: str | None = None) -> str | None:
    data = result.get('data') if isinstance(result, dict) else None
    if not isinstance(data, list) or not data or not all(map(_valid_embedding, data)):
        raise invalid_embedding_response()
    if gateway_id is None and 'id' not in result:
        return None
    receipt_id = gateway_id if gateway_id is not None else result['id']
    if not isinstance(receipt_id, str) or not receipt_id.strip():
        raise invalid_embedding_response()
    return receipt_id


def invalid_embedding_response() -> ApiError:
    return api_failure(
        'api.invalid_response',
        {
            'path': 'embeddings',
            'expected': 'a non-empty JSON embedding list with an optional non-empty ID',
            'actual': 'missing or invalid',
        },
    )
