"""Wire constraints for non-streaming OpenAI Embeddings requests."""

from __future__ import annotations

from ..utils.errors import ApiError, api_failure
from ..utils.json import parse_json


def embedding_receipt_id(body: bytes) -> str | None:
    """Validate the envelope. The OpenAI SDK owns vector decoding."""
    try:
        value = parse_json(body)
    except ValueError:
        raise invalid_embedding_response() from None
    if not isinstance(value, dict):
        raise invalid_embedding_response()
    data = value.get('data')
    if not isinstance(data, list) or not data:
        raise invalid_embedding_response()
    if 'id' not in value:
        return None
    receipt_id = value['id']
    if not isinstance(receipt_id, str) or not receipt_id:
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
