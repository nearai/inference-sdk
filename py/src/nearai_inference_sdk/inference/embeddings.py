"""Wire constraints for non-streaming OpenAI Embeddings requests."""

from __future__ import annotations

from typing import Any

from ..utils.errors import ApiError, api_failure
from ..utils.json import parse_json
from .options import PreflightOptions


def validate_embedding_mode(options: PreflightOptions) -> None:
    if options.e2ee and (
        options.e2ee_version != 4 or options.model_key_mode is not None
    ):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'e2ee',
                'reason': 'unsupported_value',
                'expected': 'E2EE v4 with the default model key for embeddings',
            },
        )


def validate_embedding_request(body: dict[str, Any]) -> None:
    if body.get('stream') is True:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'stream',
                'reason': 'unsupported_value',
                'expected': 'non-streaming embeddings',
            },
        )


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
