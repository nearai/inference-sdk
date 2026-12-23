"""Shared Cloud API connection for models, attestations and signatures."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal
from urllib.parse import quote, urlencode, urlsplit

import aiohttp
import httpx

from ..boundaries.cloud_api import (
    decode_completion_signature,
    decode_gateway_attestation_report,
    decode_model_attestation_capabilities,
    decode_model_attestation_report,
    require_matching_nonce,
)
from ..boundaries.signing_address import validate_signing_address
from ..inference.protocol import parse_json
from ..transport.retry import retry_fetch, should_retry_response, validate_retries
from ..transport.verification import FetchResponse
from ..transport.verification import fetch as default_fetch
from ..types.attestation_common import SigningAlgo
from ..types.chat import CompletionSignature
from ..types.cloud_api import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    NO_ALIASING_HEADER,
    FetchedGatewayAttestation,
    FetchedModelAttestations,
    ModelAttestationCapabilities,
)
from ..types.verification import GatewayClientBinding, ModelClientBinding
from ..utils.common import generate_nonce
from ..utils.errors import ApiError, VerificationError, api_failure


def validate_model_path_segment(model: str) -> None:
    """Reject IDs that HTTP path normalization would resolve to another URL."""
    if model in {'.', '..'}:
        raise _invalid_input(
            'model',
            'unsupported_value',
            expected='a model ID other than "." or ".."',
            actual=model,
        )


@dataclass(frozen=True)
class _CloudApiJsonResponse:
    json: object
    peer_spki_fingerprint: str | None


class _ClientClosed(RuntimeError):
    """Client shutdown is independent of transport failures."""


class CloudApiConnection:
    """HTTP settings shared by catalog, evidence, and signature requests."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL,
        headers: Mapping[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
        max_retries: int = 0,
    ) -> None:
        self._api_key = api_key
        self._base_url = _validate_base_url(base_url).rstrip('/')
        self._headers = {name.lower(): value for name, value in (headers or {}).items()}
        for name, value in self._headers.items():
            if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", name):
                raise _invalid_input(
                    'headers', 'invalid_header_value', expected='an HTTP header name'
                )
            _validate_header_value(value, 'headers')
        if api_key is not None:
            self._headers.pop('api-key', None)
        self._http_client = http_client
        self._max_retries = validate_retries(max_retries)
        self._closed = False

    def close(self) -> None:
        self._closed = True

    def ensure_open(self) -> None:
        if self._closed:
            raise _ClientClosed('InferenceClient is closed')

    def _with_http_client(self, http_client: httpx.AsyncClient) -> CloudApiConnection:
        """Keep the same credentials and retry policy on an attested connection."""
        return CloudApiConnection(
            self._api_key,
            base_url=self._base_url,
            headers=self._headers,
            http_client=http_client,
            max_retries=self._max_retries,
        )

    async def fetch_completion_signature(
        self,
        completion_id: str,
        *,
        signing_algo: SigningAlgo | None = None,
    ) -> CompletionSignature:
        """Fetch a signature using this client's configured credentials.

        Workspace-scoped lookup requires the completion's organization and workspace.
        A retryable 404 can also mean inaccessible or unowned historical data. This
        method uses only the configured retry budget and never changes credentials.
        """

        query: dict[str, str] = {}
        if signing_algo is not None:
            query['signing_algo'] = signing_algo
        if completion_id in {'', '.', '..'}:
            raise _invalid_input('completion_id', 'unsupported_value')
        signature_id = quote(completion_id, safe='')
        response = await self._get_json(
            f'signature/{signature_id}',
            'completion_signature',
            query=query,
        )
        return decode_completion_signature(response.json)

    async def _get_json(
        self,
        path: str,
        resource: str,
        *,
        query: Mapping[str, str] | None = None,
        capture_peer_spki: bool = False,
        extra_headers: Mapping[str, str] | None = None,
    ) -> _CloudApiJsonResponse:
        url = f'{self._base_url}/{path}'
        if query:
            url += '?' + urlencode(query)
        headers = dict(self._headers)
        if extra_headers is not None:
            headers.update(extra_headers)
        gateway = resource == 'gateway_attestation'
        if gateway:
            for name in ('authorization', 'api-key', 'x-api-key'):
                headers.pop(name, None)
        elif self._api_key is not None:
            _validate_header_value(self._api_key, 'api_key')
            headers['authorization'] = f'Bearer {self._api_key}'

        async def send() -> FetchResponse:
            self.ensure_open()
            # Bootstrap must observe the peer on its own evidence connection.
            if self._http_client is None or gateway:
                return await default_fetch(
                    url,
                    headers=headers,
                    _capture_peer_spki=capture_peer_spki,
                    allow_redirects=False,
                    verification=True,
                )
            async with self._http_client.stream(
                'GET', url, headers=headers, follow_redirects=False
            ) as response:
                return FetchResponse(
                    status=response.status_code,
                    body=await response.aread() if response.is_success else b'',
                    headers=response.headers,
                )

        extra_statuses = (425, 404) if resource == 'completion_signature' else (425,)
        try:
            response = await retry_fetch(
                self._max_retries, send, extra_statuses=extra_statuses
            )
        except (_ClientClosed, VerificationError):
            raise
        except Exception as error:
            body_failure = isinstance(
                error, (aiohttp.ClientPayloadError, httpx.ReadError)
            )
            raise api_failure(
                'api.transport_failed',
                {
                    'resource': resource,
                    'reason': 'response_body' if body_failure else 'request',
                },
                retryable=True,
                cause=error,
            ) from error
        if not response.ok:
            raise api_failure(
                'api.http_status',
                {'resource': resource, 'status': response.status},
                retryable=should_retry_response(
                    response.status, response.headers, extra_statuses
                ),
            )
        try:
            json_body = parse_json(response.body)
        except ValueError as error:
            raise api_failure(
                'api.invalid_json', {'resource': resource}, cause=error
            ) from error
        return _CloudApiJsonResponse(
            json=json_body,
            peer_spki_fingerprint=response.peer_spki_fingerprint,
        )

    async def _model_json(self, model: str) -> object:
        if not model:
            raise _invalid_input('model', 'missing_model')
        validate_model_path_segment(model)
        response = await self._get_json(
            f'model/{quote(model, safe="")}',
            'model_metadata',
        )
        return response.json

    async def _model_attestation_capabilities(
        self,
        model: str,
    ) -> ModelAttestationCapabilities:
        """Read only the fields used to select a verification policy."""
        return decode_model_attestation_capabilities(await self._model_json(model))

    async def fetch_model_attestations(
        self,
        model: str,
        *,
        signing_algo: SigningAlgo | None = None,
        signing_address: str | None = None,
        key_mode: Literal['ephemeral'] | None = None,
    ) -> FetchedModelAttestations:
        """Fetch the current NEAR model evidence with a fresh client nonce."""

        if not model:
            raise _invalid_input('model', 'missing_model')
        if key_mode not in (None, 'ephemeral'):
            raise api_failure(
                'api.invalid_input',
                {'field': 'key_mode', 'reason': 'unsupported_value'},
            )
        if key_mode == 'ephemeral' and signing_algo is None:
            signing_algo = 'ed25519'

        if signing_address is not None:
            validate_signing_address(signing_address, signing_algo, 'signing_address')
        nonce = generate_nonce()
        query: dict[str, str] = {
            'model': model,
            'provider': 'near',
            'nonce': nonce,
            'include_tls_fingerprint': 'false',
        }
        if key_mode is not None:
            query['key_mode'] = key_mode
        if signing_algo is not None:
            query['signing_algo'] = signing_algo
        if signing_address is not None:
            query['signing_address'] = signing_address
        response = await self._get_json(
            'attestation/report',
            'model_attestation',
            query=query,
            extra_headers={NO_ALIASING_HEADER: 'true'},
        )
        attestations = decode_model_attestation_report(
            response.json, allow_partial=key_mode == 'ephemeral'
        )
        if key_mode != 'ephemeral':
            for attestation in attestations:
                require_matching_nonce(attestation.nonce, nonce, 'model_attestation')
        return FetchedModelAttestations(
            attestations=attestations,
            client_binding=ModelClientBinding(
                nonce=nonce,
                ephemeral_model=model if key_mode == 'ephemeral' else None,
                ephemeral_signing_algo=signing_algo
                if key_mode == 'ephemeral'
                else None,
            ),
        )

    async def fetch_gateway_attestation(
        self,
        *,
        signing_algo: SigningAlgo | None = None,
        include_spki_fingerprint: bool = True,
    ) -> FetchedGatewayAttestation:
        """Fetch Gateway evidence, optionally including its TLS fingerprint."""

        nonce = generate_nonce()
        query = {
            'nonce': nonce,
            'include_tls_fingerprint': str(include_spki_fingerprint).lower(),
        }
        if signing_algo is not None:
            query['signing_algo'] = signing_algo
        response = await self._get_json(
            'attestation/report',
            'gateway_attestation',
            query=query,
            capture_peer_spki=include_spki_fingerprint,
        )
        attestation = decode_gateway_attestation_report(response.json)
        response_includes_spki_fingerprint = attestation.spki_fingerprint is not None
        if response_includes_spki_fingerprint != include_spki_fingerprint:
            raise api_failure(
                'api.invalid_response',
                {
                    'path': 'gateway_attestation.tls_cert_fingerprint',
                    'expected': ('present' if include_spki_fingerprint else 'missing'),
                    'actual': (
                        'present' if response_includes_spki_fingerprint else 'missing'
                    ),
                },
            )
        require_matching_nonce(attestation.nonce, nonce, 'gateway_attestation')
        return FetchedGatewayAttestation(
            attestation=attestation,
            client_binding=GatewayClientBinding(
                nonce=nonce,
                spki_fingerprint=response.peer_spki_fingerprint,
            ),
        )


def _validate_header_value(value: str, field: str) -> None:
    if re.search(r'[\x00-\x08\x0a-\x1f\x7f]', value):
        raise _invalid_input(
            field,
            'invalid_header_value',
            expected='an HTTP header value',
        )


def _validate_base_url(base_url: str) -> str:
    try:
        parsed = urlsplit(base_url)
        _ = parsed.port
    except (TypeError, ValueError):
        raise _invalid_base_url() from None
    if (
        parsed.scheme not in {'http', 'https'}
        or not parsed.netloc
        or parsed.hostname is None
        or parsed.username is not None
        or '?' in base_url
        or '#' in base_url
    ):
        raise _invalid_base_url()
    return base_url


def _invalid_base_url() -> ApiError:
    return _invalid_input(
        'base_url',
        'invalid_url',
        expected='an absolute HTTP(S) URL without a query or fragment',
    )


def _invalid_input(
    field: str,
    reason: str,
    *,
    expected: str | None = None,
    actual: str | None = None,
) -> ApiError:
    details: dict[str, object] = {'field': field, 'reason': reason}
    if expected is not None:
        details['expected'] = expected
    if actual is not None:
        details['actual'] = actual
    return api_failure('api.invalid_input', details)
