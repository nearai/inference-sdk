"""Validate a complete batch before making its receipt available."""

from __future__ import annotations

from math import isfinite

import httpx

from ..utils.errors import ApiError, api_failure
from ..utils.json import parse_json
from .plan import EMBEDDINGS, InferencePlan


def _non_blank(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _valid_embedding(item: dict) -> bool:
    vector = item.get('embedding')
    if isinstance(vector, list):
        return bool(vector) and all(
            type(n) is int or isinstance(n, float) and isfinite(n) for n in vector
        )
    return _non_blank(vector)


def _valid_image(item: dict) -> bool:
    return _non_blank(item.get('url')) or _non_blank(item.get('b64_json'))


def json_receipt_id(body: bytes, headers: httpx.Headers, plan: InferencePlan) -> str:
    try:
        value = parse_json(body)
    except ValueError:
        raise invalid_result(plan) from None
    if not isinstance(value, dict):
        raise invalid_result(plan)
    data = value.get('data')
    valid = _valid_embedding if plan.path == EMBEDDINGS else _valid_image
    if not isinstance(data, list) or not data:
        raise invalid_result(plan)
    if not all(isinstance(item, dict) and valid(item) for item in data):
        raise invalid_result(plan)
    receipt_id = (
        headers.get('inference-id', '').strip()
        if plan.requires_gateway_signature
        else value.get('id')
    )
    if not _non_blank(receipt_id):
        raise invalid_result(plan)
    return receipt_id


def invalid_result(plan: InferencePlan) -> ApiError:
    return api_failure(
        'api.invalid_response',
        {
            'path': plan.path,
            'expected': 'a non-empty list of valid results and a receipt ID',
            'actual': 'missing or invalid',
        },
    )
