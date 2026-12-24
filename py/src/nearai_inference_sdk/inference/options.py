"""Independent options for deployment verification and direct inference."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Literal

import httpx

from ..cloud_api.connection import _validate_base_url
from ..golden.preflight import (
    GoldenMeasurementsVerifier,
    create_default_golden_measurements_verifier,
)
from ..receipts.receipt import ResponseReceipt
from ..transport.retry import validate_retries
from ..types.attestation_common import SigningAlgo
from ..types.cloud_api import DEFAULT_NEAR_AI_CLOUD_BASE_URL
from ..types.e2ee import E2eeModelKey, E2eeVersion
from ..types.inference_client import (
    DeploymentPolicy,
    GatewayVerificationOptions,
    ModelVerificationOptions,
)
from ..utils.errors import VerificationError, api_failure, verification_failure
from .e2ee import canonical_e2ee_public_key


@dataclass(kw_only=True)
class RequestOptions:
    api_key: str | None = field(default=None, repr=False)
    base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL
    headers: Mapping[str, str] | None = field(default=None, repr=False)
    max_retries: int = 0
    e2ee: bool = False
    e2ee_version: E2eeVersion = 4
    model_key_mode: Literal['ephemeral'] | None = None


@dataclass(kw_only=True)
class PreflightOptions(RequestOptions):
    """Gateway connection and verification policy for one deployment check."""

    ohttp: bool = False
    signing_algo: SigningAlgo = 'ed25519'
    golden_measurements: bool | GoldenMeasurementsVerifier = False
    gateway_verification: GatewayVerificationOptions | None = None
    model_verification: ModelVerificationOptions | None = None
    #: Deprecated: use ``model_verification.policy.deployment``.
    deployment_policy: DeploymentPolicy | None = None


@dataclass(kw_only=True)
class InferenceOptions(RequestOptions):
    """Send directly with an optional caller-owned HTTP client and model key."""

    http_client: httpx.AsyncClient | None = field(default=None, repr=False)
    model_key: E2eeModelKey | None = None
    receipt: ResponseReceipt | None = None


DEFAULT_CACHE_TIME_TO_LIVE_MS = 60 * 60 * 1000


def cache_seconds(field: str, value: float) -> float:
    if not math.isfinite(value) or value < 0:
        raise api_failure(
            'api.invalid_input',
            {
                'field': field,
                'reason': 'unsupported_value',
                'expected': 'a finite non-negative duration in milliseconds',
            },
        )
    return value / 1000


def resolve_golden_verifier(
    value: bool | GoldenMeasurementsVerifier,
) -> GoldenMeasurementsVerifier | None:
    if value is False:
        return None
    if value is True:
        return create_default_golden_measurements_verifier()
    if not callable(value):
        raise TypeError(
            'golden_measurements must be a bool or GoldenMeasurementsVerifier'
        )
    return value


def request_options[T: RequestOptions](options: T) -> T:
    """Snapshot connection settings before the first request or retry."""
    validate_retries(options.max_retries)
    if isinstance(options, PreflightOptions):
        _validate_preflight(options)
    _validate_e2ee(options)
    url = _validate_base_url(options.base_url).rstrip('/') + '/'
    headers = httpx.Headers(options.headers)
    if options.api_key is not None:
        headers['authorization'] = f'Bearer {options.api_key}'
        headers.pop('api-key', None)
    snapshot = replace(options, base_url=url, headers=headers)
    if isinstance(snapshot, InferenceOptions):
        snapshot.model_key = _standalone_model_key(snapshot)
    return snapshot


def _standalone_model_key(options: InferenceOptions) -> E2eeModelKey | None:
    """Use the same canonical key for routing, encryption and later verification."""
    key = options.model_key
    if key is None:
        if options.e2ee:
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'model_key',
                    'reason': 'unsupported_value',
                    'expected': 'a model key for E2EE',
                },
            )
        return None
    if key.signing_algo not in ('ed25519', 'ecdsa'):
        raise verification_failure('e2ee.model_public_key_invalid')
    try:
        _, public = canonical_e2ee_public_key(key)
    except (RuntimeError, ValueError, VerificationError) as error:
        raise verification_failure(
            'e2ee.model_public_key_invalid', cause=error
        ) from error
    if key.signing_algo == 'ecdsa':
        public = public[1:]
    return replace(key, public_key=public.hex())


def _validate_e2ee(options: RequestOptions) -> None:
    if options.e2ee_version not in (3, 4) or type(options.e2ee_version) is not int:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'e2ee_version',
                'reason': 'unsupported_value',
                'expected': '3 or 4',
                'actual': str(options.e2ee_version),
            },
        )
    if options.model_key_mode is not None and not (
        options.model_key_mode == 'ephemeral'
        and options.e2ee
        and options.e2ee_version == 4
    ):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'model_key_mode',
                'reason': 'unsupported_value',
                'expected': 'ephemeral with model E2EE v4 through the Gateway',
            },
        )


def _validate_preflight(options: PreflightOptions) -> None:
    if options.ohttp and options.signing_algo != 'ed25519':
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'signing_algo',
                'reason': 'unsupported_value',
                'expected': 'ed25519 when OHTTP is enabled',
                'actual': options.signing_algo,
            },
        )
    if options.signing_algo not in ('ed25519', 'ecdsa'):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'signing_algo',
                'reason': 'unsupported_value',
                'expected': 'ed25519 or ecdsa',
            },
        )
