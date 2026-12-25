"""Decode Cloud API responses and report validation errors at their wire paths."""

from __future__ import annotations

from typing import NoReturn

from pydantic import ValidationError
from pydantic_core import ErrorDetails

from ..schemas import (
    CloudCompletionSignatureSchema,
    CloudGatewayAttestationResponseSchema,
    CloudGatewayAttestationSchema,
    CloudModelAttestationResponseSchema,
    CloudModelAttestationSchema,
    CloudUnavailableSignatureSchema,
    ModelMetadataResponseSchema,
    OhttpAttestationSchema,
)
from ..types.attestation_common import (
    SigningAlgo,
    SigningIdentity,
    signing_address_size,
)
from ..types.attestation_gateway import GatewayAttestation
from ..types.attestation_model import ModelAttestation
from ..types.chat import CompletionSignature
from ..types.cloud_api import ModelAttestationCapabilities
from ..types.compose_manager import ComposeManagerAttestation
from ..types.ohttp import OhttpAttestation
from ..utils.common import hex_to_bytes
from ..utils.errors import ApiError, VerificationError, api_failure

SIGNATURE_RESPONSE_FIELDS = {
    'text',
    'signature',
    'signing_address',
    'signing_algo',
    'signature_kind',
}


def decode_model_attestation_capabilities(
    value: object,
) -> ModelAttestationCapabilities:
    try:
        raw = ModelMetadataResponseSchema.model_validate(value).metadata
    except ValidationError as error:
        _raise_invalid_wire_response(error, root='model metadata')
    return ModelAttestationCapabilities(
        provider_type=raw.provider_type,
        attestation_supported=raw.attestation_supported,
    )


def decode_model_attestation_report(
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
                    decode_model_attestation_report({'model_attestations': [entry]})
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


def decode_gateway_attestation_report(value: object) -> GatewayAttestation:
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
    raw: CloudModelAttestationSchema, label: str
) -> ModelAttestation:
    manager = raw.compose_manager_attestation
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
        encryption_public_key=raw.encryption_public_key,
        reported_model_name=raw.model_name,
        key_mode=raw.key_mode,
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
        signing_public_key=raw.signing_public_key,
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


def receipt_unavailable() -> ApiError:
    return api_failure(
        'api.completion_signature_unavailable',
        {
            'providerErrorCode': 'receipt_unavailable',
            'providerMessage': 'Model receipt unavailable',
        },
    )


def decode_completion_signature(value: object) -> CompletionSignature:
    if isinstance(value, dict) and SIGNATURE_RESPONSE_FIELDS.isdisjoint(value):
        try:
            unavailable = CloudUnavailableSignatureSchema.model_validate(value)
        except ValidationError as error:
            if value.get('status') == 'unavailable':
                raise receipt_unavailable() from None
            _raise_invalid_wire_response(error, root='signature')
        raise api_failure(
            'api.completion_signature_unavailable',
            {
                'providerErrorCode': unavailable.error_code,
                'providerMessage': unavailable.message,
            },
        )
    try:
        raw = CloudCompletionSignatureSchema.model_validate(value)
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


def _validate_api_signing_address(
    address: str, algorithm: SigningAlgo, label: str
) -> None:
    expected_bytes = signing_address_size(algorithm)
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


def require_matching_nonce(reported: str, requested: str, resource: str) -> None:
    if _api_hex_to_bytes(reported, f'{resource}.request_nonce') == hex_to_bytes(
        requested, 'nonce'
    ):
        return
    raise api_failure('api.nonce_mismatch', {'resource': resource})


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


def _describe_value(value: object) -> str:
    if value is None:
        return 'null'
    if isinstance(value, list):
        return 'array'
    if isinstance(value, dict):
        return 'object'
    return type(value).__name__
