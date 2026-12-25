"""Endpoint and envelope rules shared by both E2EE v4 profiles."""

from collections.abc import Collection
from typing import Any

from ...types.e2ee import E2eeV4EndpointPath
from ...utils.errors import verification_failure

STREAM_ENDPOINTS = frozenset({'/v1/chat/completions', '/v1/completions'})

_ALLOWED_OUTER_METADATA_KEYS = frozenset(
    {'id', 'object', 'created', 'model', 'service_tier', 'usage'}
)


def validate_outer_envelope(
    obj: dict[str, Any],
    allowed_ciphertext_keys: Collection[str],
    *,
    is_sse: bool,
) -> None:
    for key, val in obj.items():
        if key in allowed_ciphertext_keys:
            continue
        if key not in _ALLOWED_OUTER_METADATA_KEYS:
            field_name = (
                'sse_unauthenticated_error' if is_sse and key == 'error' else key
            )
            raise verification_failure('e2ee.decryption_failed', {'field': field_name})
        if val is None:
            continue
        if key == 'id':
            if not isinstance(val, str) or not val:
                raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
        elif key in ('object', 'model', 'service_tier'):
            if not isinstance(val, str):
                raise verification_failure('e2ee.decryption_failed', {'field': key})
        elif key == 'created':
            if type(val) is not int:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'created'}
                )
        elif key == 'usage' and not isinstance(val, dict):
            raise verification_failure('e2ee.decryption_failed', {'field': 'usage'})


E2EE_V4_SUPPORTED_ENDPOINTS: tuple[E2eeV4EndpointPath, ...] = (
    '/v1/chat/completions',
    '/v1/completions',
    '/v1/embeddings',
    '/v1/images/generations',
)


def supports_pq_endpoint(path: str | None) -> bool:
    return path in E2EE_V4_SUPPORTED_ENDPOINTS and path != '/v1/completions'
