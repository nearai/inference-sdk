"""Parse a JSON inference request once, then prepare each send."""

from __future__ import annotations

import httpx

from ..transport.headers import remove_e2ee_headers
from ..types.attestation_common import is_pq
from ..types.cloud_api import NO_ALIASING_HEADER
from ..utils.errors import api_failure, verification_failure
from ..utils.json import parse_json
from .e2ee_request import decode_inference_request, prepare_decoded_request
from .embeddings import validate_embedding_mode
from .endpoints import EMBEDDINGS, MESSAGES, Endpoint
from .options import RequestOptions
from .protocol import Operation, Route


async def parse_json_request(
    request: httpx.Request,
    headers: httpx.Headers,
    endpoint: Endpoint,
    options: RequestOptions,
) -> Operation:
    if options.e2ee and endpoint.encrypted_path is None:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'e2ee',
                'reason': 'unsupported_value',
                'expected': f'E2EE disabled for {endpoint.path}',
            },
        )
    pq = is_pq(options.signing_algo)
    if endpoint is EMBEDDINGS and not pq:
        validate_embedding_mode(options)
    parsed = await decode_inference_request(request)
    if pq and options.e2ee:
        from .pq_e2ee_v4 import validate_stream

        validate_stream(endpoint.encrypted_path, parsed)
    elif endpoint.non_streaming and parsed.get('stream') is True:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'stream',
                'reason': 'unsupported_value',
                'expected': f'non-streaming {endpoint.path}',
            },
        )
    if endpoint is MESSAGES:
        headers.pop('x-api-key', None)
        if options.headers and 'x-api-key' in options.headers:
            headers['x-api-key'] = options.headers['x-api-key']
        headers.setdefault('anthropic-version', '2023-06-01')
    headers.pop('transfer-encoding', None)
    headers.pop('trailer', None)

    def prepare(route: Route):
        wire = httpx.Request(
            request.method,
            request.url,
            headers=headers,
            content=request.content,
            extensions=request.extensions,
        )
        model_key = route.model_key
        if options.e2ee and endpoint.encrypted_path is not None:
            if model_key is None:
                raise verification_failure('policy.model_attestation_required')
            # Only v3 mutates parsed fields in place. Rebuild them from the original bytes.
            body = parse_json(request.content) if options.e2ee_version == 3 else parsed
            encrypted = prepare_decoded_request(
                wire,
                model_key,
                body,
                options.e2ee_version,
                endpoint_path=endpoint.encrypted_path,
                key_mode=options.model_key_mode,
            )
            return encrypted.request, encrypted

        remove_e2ee_headers(wire.headers)
        wire.headers[NO_ALIASING_HEADER] = 'true'
        if pq:
            wire.headers['x-signing-algo'] = options.signing_algo
        elif endpoint.pin_model_key and model_key is not None:
            wire.headers['x-model-pub-key'] = model_key.public_key
        return wire, None

    return Operation(
        parsed['model'],
        'completion',
        prepare,
        endpoint.pin_model_key,
        parsed.get('stream') is True,
    )
