"""Decode and validate the inference request before selecting a session."""

from __future__ import annotations

from typing import Any

import httpx
from pydantic import ValidationError

from ..schemas import CompletionRequestModelSchema
from ..utils.errors import api_failure
from .protocol import parse_json


async def decode_inference_request(request: httpx.Request) -> dict[str, Any]:
    """Buffer the JSON body and validate the model before attestation."""

    try:
        body = parse_json(await request.aread())
    except ValueError as cause:
        raise api_failure(
            'api.invalid_input',
            {'field': 'request body', 'reason': 'invalid_json'},
            cause=cause,
        ) from cause
    try:
        CompletionRequestModelSchema.model_validate(body)
        return body
    except ValidationError as cause:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'request body',
                'reason': 'unsupported_value',
                'expected': 'a JSON inference request with a string model',
            },
            cause=cause,
        ) from cause
