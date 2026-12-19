"""NEAR AI Cloud evidence retrieval and local signer selection."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal, NoReturn
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

import httpx
from pydantic import ValidationError
from pydantic_core import ErrorDetails
from typing_extensions import deprecated

from ..schemas import (
    CloudCompletionSignatureSchema,
    CloudGatewayAttestationResponseSchema,
    CloudGatewayAttestationSchema,
    CloudModelAttestationResponseSchema,
    CloudModelAttestationSchema,
    CloudUnavailableSignatureSchema,
    DirectCompletionSignatureSchema,
    DirectModelAttestationSchema,
    ModelMetadataResponseSchema,
    OhttpAttestationSchema,
)
from ..types.attestation_common import SigningAlgo, SigningIdentity
from ..types.attestation_gateway import GatewayAttestation
from ..types.attestation_model import ModelAttestation
from ..types.chat import (
    CompletionSignature,
    CompletionSignatureReference,
)
from ..types.cloud_api import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    NO_ALIASING_HEADER,
    FetchedGatewayAttestation,
    FetchedModelAttestations,
    ModelMetadata,
)
from ..types.compose_manager import ComposeManagerAttestation
from ..types.models import ModelCatalog, ModelCatalogEntry, ModelList
from ..types.ohttp import OhttpAttestation
from ..types.verification import (
    GatewayClientBinding,
    ModelClientBinding,
    VerifiedModelAttestation,
)
from ..utils.common import generate_nonce, hex_to_bytes
from ..utils.errors import (
    ApiError,
    VerificationError,
    api_failure,
)
from ..utils.fetch import FetchResponse
from ..utils.fetch import fetch as default_fetch

SIGNATURE_RESPONSE_FIELDS = {
    'text',
    'signature',
    'signing_address',
    'signing_algo',
    'signature_kind',
}

__all__ = [
    'AttestationClient',
    'find_model_attestation_for_signature',
    'find_model_attestations_for_signature',
    'supports_near_model_attestation',
]


def supports_near_model_attestation(metadata: ModelMetadata) -> bool:
    """Return whether NEAR model attestation reports are expected for a model."""

    return metadata.provider_type == 'vllm' and metadata.attestation_supported


@dataclass(frozen=True)
class _CloudApiJsonResponse:
    json: object
    peer_spki_fingerprint: str | None


class _ApiClient:
    """Shared HTTP configuration and signature retrieval for both endpoint types."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL,
        headers: Mapping[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = _validate_base_url(base_url)
        self._headers = {name.lower(): value for name, value in (headers or {}).items()}
        self._http_client = http_client

    async def fetch_completion_signature(
        self,
        completion_id: str,
        *,
        signing_algo: SigningAlgo | None = None,
    ) -> CompletionSignature:
        """Fetch a signature using this client's configured credentials.

        Workspace-scoped lookup requires the completion's organization and workspace.
        A retryable 404 can also mean inaccessible or unowned historical data. This
        method does not retry or change credentials; bound application retries.
        """

        query: dict[str, str] = {}
        if signing_algo is not None:
            query['signing_algo'] = signing_algo
        # urllib leaves dots unescaped; HTTPX normalizes bare '.' and '..'.
        signature_id = quote(completion_id, safe='').replace('.', '%2E')
        response = await self._get_json(
            _endpoint(
                self._base_url,
                f'signature/{signature_id}',
                query,
            ),
            'completion_signature',
        )
        return self._decode_signature(response.json)

    async def _get_json(
        self,
        url: str,
        resource: str,
        *,
        capture_peer_spki: bool = False,
        extra_headers: Mapping[str, str] | None = None,
        authenticate: bool = True,
    ) -> _CloudApiJsonResponse:
        headers = dict(self._headers)
        if extra_headers is not None:
            headers.update(extra_headers)
        if not authenticate:
            for name in ('authorization', 'api-key', 'x-api-key'):
                headers.pop(name, None)
        elif self._api_key is not None:
            headers['authorization'] = _authorization_header(self._api_key)
        try:
            # Bootstrap must observe the peer on its own evidence connection;
            # a caller-supplied ordinary API transport cannot replace it.
            if self._http_client is None or resource == 'gateway_attestation':
                response = await default_fetch(
                    url,
                    headers=headers,
                    _capture_peer_spki=capture_peer_spki,
                    allow_redirects=False,
                )
            else:
                http_response = await self._http_client.get(
                    url, headers=headers, follow_redirects=False
                )
                response = FetchResponse(
                    status=http_response.status_code,
                    body=http_response.content,
                    headers=http_response.headers,
                )
        except VerificationError:
            # A pinned internal transport has already started TLS verification.
            raise
        except Exception as error:
            raise api_failure(
                'api.transport_failed',
                {'resource': resource, 'reason': 'request'},
                retryable=True,
                cause=error,
            ) from error
        if not response.ok:
            raise api_failure(
                'api.http_status',
                {'resource': resource, 'status': response.status},
                retryable=_is_retryable_status(response.status, resource),
            )
        try:
            json_body = json.loads(response.text())
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise api_failure(
                'api.invalid_json', {'resource': resource}, cause=error
            ) from error
        return _CloudApiJsonResponse(
            json=json_body,
            peer_spki_fingerprint=response.peer_spki_fingerprint,
        )

    @staticmethod
    def _decode_signature(value: object) -> CompletionSignature:
        return _decode_completion_signature(value)


@dataclass(frozen=True, slots=True)
class _Models:
    _api: AttestationClient
    _ensure_open: Callable[[], None]

    async def list_catalog(
        self, *, limit: int | None = None, offset: int | None = None
    ) -> ModelCatalog:
        self._ensure_open()
        query = {}
        if limit is not None:
            query['limit'] = str(limit)
        if offset is not None:
            query['offset'] = str(offset)
        response = await self._api._get_json(
            _endpoint(self._api._base_url, 'model/list', query), 'model_metadata'
        )
        try:
            return ModelCatalog.model_validate(response.json)
        except ValidationError as error:
            _raise_invalid_wire_response(error, root='model catalog')

    async def retrieve(self, model: str) -> ModelCatalogEntry:
        self._ensure_open()
        if not model:
            raise _invalid_input('model', 'unsupported_value')
        response = await self._api._get_model(model)
        try:
            return ModelCatalogEntry.model_validate(response.json)
        except ValidationError as error:
            _raise_invalid_wire_response(error, root='model catalog entry')

    async def list(self) -> ModelList:
        self._ensure_open()
        response = await self._api._get_json(
            _endpoint(self._api._base_url, 'models', {}), 'model_metadata'
        )
        try:
            return ModelList.model_validate(response.json)
        except ValidationError as error:
            _raise_invalid_wire_response(error, root='model list')


class AttestationClient(_ApiClient):
    """Fetch Gateway evidence, model reports, metadata, and signatures.

    ``http_client`` supplies the transport for model reports, metadata, and
    completion signatures.
    Gateway evidence uses the default transport to capture its own TLS peer.
    """

    async def _get_model(self, model: str) -> _CloudApiJsonResponse:
        if model in {'.', '..'}:
            raise _invalid_input('model', 'unsupported_value')
        return await self._get_json(
            _endpoint(self._base_url, f'model/{quote(model, safe="")}', {}),
            'model_metadata',
        )

    async def fetch_model_metadata(self, model: str) -> ModelMetadata:
        """Read catalog capabilities; metadata alone is not model verification."""

        response = await self._get_model(model)
        try:
            raw = ModelMetadataResponseSchema.model_validate(response.json).metadata
        except ValidationError as error:
            _raise_invalid_wire_response(error, root='model metadata')
        return ModelMetadata(
            provider_type=raw.provider_type,
            attestation_supported=raw.attestation_supported,
        )

    async def fetch_model_attestations(
        self,
        model: str,
        *,
        signing_algo: SigningAlgo | None = None,
        signing_address: str | None = None,
        key_mode: Literal['ephemeral'] | None = None,
    ) -> FetchedModelAttestations:
        """Fetch the current NEAR model evidence with a fresh client nonce."""

        if key_mode not in (None, 'ephemeral'):
            raise api_failure(
                'api.invalid_input',
                {'field': 'key_mode', 'reason': 'unsupported_value'},
            )
        if key_mode == 'ephemeral' and signing_algo is None:
            signing_algo = 'ed25519'

        if signing_address is not None:
            _validate_input_signing_address(
                signing_address,
                signing_algo,
                'signing_address',
            )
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
            _endpoint(self._base_url, 'attestation/report', query),
            'model_attestation',
            extra_headers={NO_ALIASING_HEADER: 'true'},
        )
        attestations = _decode_model_attestation_report(
            response.json, allow_partial=key_mode == 'ephemeral'
        )
        if key_mode != 'ephemeral':
            for attestation in attestations:
                _require_matching_api_nonce(
                    attestation.nonce, nonce, 'model_attestation'
                )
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
            _endpoint(
                self._base_url,
                'attestation/report',
                query,
            ),
            'gateway_attestation',
            capture_peer_spki=include_spki_fingerprint,
            authenticate=False,
        )
        attestation = _decode_gateway_attestation_report(response.json)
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
        _require_matching_api_nonce(attestation.nonce, nonce, 'gateway_attestation')
        return FetchedGatewayAttestation(
            attestation=attestation,
            client_binding=GatewayClientBinding(
                nonce=nonce,
                spki_fingerprint=response.peer_spki_fingerprint,
            ),
        )


def find_model_attestations_for_signature(
    attestations: tuple[VerifiedModelAttestation, ...] | list[VerifiedModelAttestation],
    signature: CompletionSignatureReference,
) -> tuple[VerifiedModelAttestation, ...]:
    """Return all verified reports matching a provider signature's signing identity.

    Use ``verify_model_response`` to verify the response signature.
    """

    return _matching_model_attestations(attestations, signature)


def _matching_model_attestations(
    attestations: tuple[VerifiedModelAttestation, ...] | list[VerifiedModelAttestation],
    signature: CompletionSignatureReference,
) -> tuple[VerifiedModelAttestation, ...]:
    if signature.kind != 'provider_tee':
        raise _invalid_input(
            'signature.kind',
            'unsupported_value',
            expected='provider_tee',
            actual=signature.kind,
        )

    signer = signature.signer
    requested_signing_address = _validate_input_signer(
        signer,
        'signature.signer',
    )
    matches: list[VerifiedModelAttestation] = []
    for index, attestation in enumerate(attestations):
        attestation_signing_address = _validate_input_signer(
            attestation.signer,
            f'attestations[{index}].signer',
        )
        if (
            attestation.signer.signing_algo == signer.signing_algo
            and attestation_signing_address == requested_signing_address
        ):
            matches.append(attestation)
    if not matches:
        raise api_failure('api.model_attestation_signer_not_found')
    return tuple(matches)


@deprecated('Use find_model_attestations_for_signature instead.')
def find_model_attestation_for_signature(
    attestations: tuple[VerifiedModelAttestation, ...] | list[VerifiedModelAttestation],
    signature: CompletionSignatureReference,
) -> VerifiedModelAttestation:
    """Return the first verified report matching a provider signature.

    Deprecated: use ``find_model_attestations_for_signature`` for shared signers.
    """
    return _matching_model_attestations(attestations, signature)[0]


def _authorization_header(api_key: str) -> str:
    value = f'Bearer {api_key}'
    if any(byte != 0x09 and (byte < 0x20 or byte == 0x7F) for byte in value.encode()):
        raise _invalid_input(
            'api_key',
            'invalid_header_value',
            expected='an HTTP header value',
        )
    return value


def _decode_model_attestation_report(
    value: object, *, allow_partial: bool = False
) -> tuple[ModelAttestation, ...]:
    if allow_partial:
        if not isinstance(value, dict) or not isinstance(
            value.get('model_attestations', []), list
        ):
            raise api_failure(
                'api.invalid_response',
                {'path': 'model_attestations', 'expected': 'an array'},
            )
        reports = []
        first_error = None
        for entry in value.get('model_attestations', []):
            try:
                reports.extend(
                    _decode_model_attestation_report({'model_attestations': [entry]})
                )
            except ApiError as error:
                first_error = first_error or error
        if not reports and first_error is not None:
            raise first_error
        return tuple(reports)

    try:
        report = CloudModelAttestationResponseSchema.model_validate(value)
    except ValidationError as error:
        _raise_invalid_wire_response(
            error,
            root='model attestation report',
            nested_record_field='model_attestations',
        )
    return tuple(
        _map_model_attestation(raw, f'model_attestations[{index}]')
        for index, raw in enumerate(report.model_attestations)
    )


def _decode_gateway_attestation_report(value: object) -> GatewayAttestation:
    try:
        report = CloudGatewayAttestationResponseSchema.model_validate(value)
    except ValidationError as error:
        _raise_invalid_wire_response(
            error,
            root='gateway attestation report',
            nested_record_field='gateway_attestation',
        )
    return _map_gateway_attestation(
        report.gateway_attestation,
        'gateway_attestation',
        ohttp_attestation=(
            _map_ohttp_attestation(report.ohttp_attestation)
            if report.ohttp_attestation is not None
            else None
        ),
    )


def _map_model_attestation(
    raw: CloudModelAttestationSchema | DirectModelAttestationSchema, label: str
) -> ModelAttestation:
    # Direct reports carry manager evidence only on the response envelope.
    manager = getattr(raw, 'compose_manager_attestation', None)
    if raw.signing_public_key is not None:
        _api_hex_to_bytes(raw.signing_public_key, f'{label}.signing_public_key')
    return ModelAttestation(
        nonce=_validate_api_nonce(raw.request_nonce, f'{label}.request_nonce'),
        signer=_api_signer(raw.signing_algo, raw.signing_address, label),
        dstack_attestation=raw.dstack_attestation,
        intel_quote=raw.intel_quote,
        event_log=raw.event_log,
        app_compose=raw.info.tcb_info.app_compose,
        vm_config=raw.info.vm_config if isinstance(raw.info.vm_config, str) else None,
        reported_quote_data=raw.report_data,
        nvidia_payload=raw.nvidia_payload,
        signing_public_key=raw.signing_public_key,
        reported_model_name=raw.model_name,
        key_mode=raw.key_mode if isinstance(raw, CloudModelAttestationSchema) else None,
        compose_manager_attestation=(
            None
            if manager is None
            else ComposeManagerAttestation(
                actions=tuple(action.root for action in manager.actions),
                actions_hash=manager.actions_hash,
                nonce=manager.nonce,
                intel_quote=manager.quote,
                event_log=manager.event_log,
                reported_quote_data=manager.report_data,
            )
        ),
    )


def _map_gateway_attestation(
    raw: CloudGatewayAttestationSchema,
    label: str,
    *,
    ohttp_attestation: OhttpAttestation | None = None,
) -> GatewayAttestation:
    return GatewayAttestation(
        nonce=_validate_api_nonce(raw.request_nonce, f'{label}.request_nonce'),
        signer=_api_signer(raw.signing_algo, raw.signing_address, label),
        intel_quote=raw.intel_quote,
        event_log=raw.event_log,
        app_compose=raw.info.tcb_info.app_compose,
        vm_config=raw.info.vm_config if isinstance(raw.info.vm_config, str) else None,
        spki_fingerprint=raw.tls_cert_fingerprint,
        reported_quote_data=raw.report_data,
        ohttp_attestation=ohttp_attestation,
    )


def _map_ohttp_attestation(raw: OhttpAttestationSchema) -> OhttpAttestation:
    for field, value, byte_length in (
        ('signing_key', raw.signing_key, 32),
        ('key_config', raw.key_config, None),
        ('signature', raw.signature, 64),
    ):
        label = f'ohttp_attestation.{field}'
        decoded = _api_hex_to_bytes(value, label)
        if byte_length is not None and len(decoded) != byte_length:
            raise _invalid_response(
                label, f'{byte_length}-byte hexadecimal text', value
            )
    return OhttpAttestation(
        signing_algo=raw.signing_algo,
        signing_key=raw.signing_key,
        key_config=raw.key_config,
        signature=raw.signature,
    )


def _decode_completion_signature(
    value: object,
    schema: type[
        CloudCompletionSignatureSchema | DirectCompletionSignatureSchema
    ] = CloudCompletionSignatureSchema,
) -> CompletionSignature:
    if isinstance(value, dict) and not (SIGNATURE_RESPONSE_FIELDS & set(value)):
        try:
            unavailable = CloudUnavailableSignatureSchema.model_validate(value)
        except ValidationError as error:
            _raise_invalid_wire_response(error, root='signature')
        raise api_failure(
            'api.completion_signature_unavailable',
            {
                'providerErrorCode': unavailable.error_code,
                'providerMessage': unavailable.message,
            },
        )
    try:
        raw = schema.model_validate(value)
    except ValidationError as error:
        _raise_invalid_wire_response(error, root='signature')
    return CompletionSignature(
        kind=raw.signature_kind,
        signed_text=raw.text,
        signature=raw.signature,
        signer=_api_signer(raw.signing_algo, raw.signing_address, 'signature'),
    )


def _raise_invalid_wire_response(
    error: ValidationError,
    *,
    root: str,
    nested_record_field: str | None = None,
) -> NoReturn:
    issue = error.errors(include_url=False)[0]
    path = _wire_error_path(root, issue, nested_record_field)
    raise _invalid_response(path, issue['msg'], issue.get('input'), error) from error


def _wire_error_path(
    root: str, issue: ErrorDetails, nested_record_field: str | None
) -> str:
    location = issue['loc']
    if location[:1] == ('ohttp_attestation',):
        return _format_api_path(location)
    if (
        nested_record_field is not None
        and location[:1] == (nested_record_field,)
        and (
            len(location) > 1
            or (
                nested_record_field == 'gateway_attestation'
                and issue.get('type') != 'missing'
            )
        )
    ):
        return _format_api_path(location)
    nested = _format_api_path(location)
    return root if not nested else f'{root}.{nested}'


def _format_api_path(location: tuple[object, ...]) -> str:
    path = ''
    for part in location:
        if isinstance(part, int):
            path = f'{path}[{part}]'
        elif path:
            path = f'{path}.{part}'
        else:
            path = str(part)
    return path


def _api_signer(algorithm: SigningAlgo, address: str, label: str) -> SigningIdentity:
    _validate_api_signing_address(address, algorithm, f'{label}.signing_address')
    return SigningIdentity(signing_algo=algorithm, signing_address=address)


def _endpoint(base_url: str, path: str, query: Mapping[str, str]) -> str:
    parsed = urlsplit(base_url)
    normalized_path = f'{parsed.path.rstrip("/")}/{path}'
    return urlunsplit(
        (parsed.scheme, parsed.netloc, normalized_path, urlencode(query), '')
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


def _validate_input_signer(signer: SigningIdentity, field: str) -> bytes:
    return _validate_input_signing_address(
        signer.signing_address,
        signer.signing_algo,
        f'{field}.signing_address',
    )


def _validate_input_signing_address(
    address: str,
    algorithm: SigningAlgo | None,
    field: str,
) -> bytes:
    address_bytes = _input_hex_to_bytes(address, field)
    if algorithm is None:
        valid_lengths = (20, 32)
        expected = 'a 20- or 32-byte hexadecimal signing address'
    else:
        expected_length = 20 if algorithm == 'ecdsa' else 32
        valid_lengths = (expected_length,)
        expected = f'{expected_length}-byte hexadecimal signing address'
    if len(address_bytes) not in valid_lengths:
        raise _invalid_input(
            field,
            'wrong_length',
            expected=expected,
            actual=f'{len(address_bytes)} bytes',
        )
    return address_bytes


def _input_hex_to_bytes(value: str, field: str) -> bytes:
    try:
        return hex_to_bytes(value, field)
    except VerificationError as error:
        raise _invalid_input(field, 'invalid_hex') from error


def _validate_api_signing_address(
    address: str, algorithm: SigningAlgo, label: str
) -> None:
    expected_bytes = 20 if algorithm == 'ecdsa' else 32
    if len(_api_hex_to_bytes(address, label)) != expected_bytes:
        raise _invalid_response(
            label, f'{expected_bytes}-byte hexadecimal signing address', address
        )


def _validate_api_nonce(value: str, label: str) -> str:
    if len(_api_hex_to_bytes(value, label)) != 32:
        raise _invalid_response(label, '32-byte hexadecimal nonce', value)
    return value


def _api_hex_to_bytes(value: str, label: str) -> bytes:
    try:
        return hex_to_bytes(value, label)
    except VerificationError as error:
        raise _invalid_response(label, 'hexadecimal text', value, error) from error


def _require_matching_api_nonce(reported: str, requested: str, resource: str) -> None:
    if _api_hex_to_bytes(reported, f'{resource}.request_nonce') == hex_to_bytes(
        requested, 'nonce'
    ):
        return
    raise api_failure('api.nonce_mismatch', {'resource': resource})


def _is_retryable_status(status: int, resource: str) -> bool:
    return (
        (resource == 'completion_signature' and status == 404)
        or status in {408, 425, 429}
        or status >= 500
    )


def _invalid_response(
    path: str,
    expected: str,
    value: object,
    cause: BaseException | None = None,
) -> ApiError:
    return api_failure(
        'api.invalid_response',
        {'path': path, 'expected': expected, 'actual': _describe_value(value)},
        cause=cause,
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


def _describe_value(value: object) -> str:
    if value is None:
        return 'null'
    if isinstance(value, list):
        return 'array'
    if isinstance(value, dict):
        return 'object'
    return type(value).__name__
