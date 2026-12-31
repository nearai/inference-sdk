"""Validate image generation before recording a response for verification."""

from typing import Any

from ..utils.errors import ApiError, api_failure


def _valid_image(item: Any) -> bool:
    return isinstance(item, dict) and any(
        isinstance(item.get(key), str) and item[key].strip()
        for key in ('url', 'b64_json')
    )


def image_receipt_id(result: Any, *, gateway_id: str | None = None) -> str | None:
    data = result.get('data') if isinstance(result, dict) else None
    if not isinstance(data, list) or not data or not all(map(_valid_image, data)):
        raise invalid_image_response()
    if gateway_id is None and 'id' not in result:
        return None
    receipt_id = gateway_id if gateway_id is not None else result['id']
    if not isinstance(receipt_id, str) or not receipt_id.strip():
        raise invalid_image_response()
    return receipt_id


def invalid_image_response() -> ApiError:
    return api_failure(
        'api.invalid_response',
        {
            'path': 'images/generations',
            'expected': 'a non-empty JSON image list with an optional non-empty ID',
            'actual': 'missing or invalid',
        },
    )
