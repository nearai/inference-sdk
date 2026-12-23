"""Connection and verification options shared by one-shot and client requests."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from ..golden.preflight import (
    GoldenMeasurementsVerifier,
    create_default_golden_measurements_verifier,
)
from ..transport.retry import validate_retries
from ..types.attestation_common import SigningAlgo
from ..types.cloud_api import DEFAULT_NEAR_AI_CLOUD_BASE_URL
from ..types.e2ee import E2eeVersion
from ..types.inference_client import (
    DeploymentPolicy,
    GatewayVerificationOptions,
    ModelVerificationOptions,
)
from ..utils.errors import api_failure

if TYPE_CHECKING:
    from ..receipts.receipt import ResponseReceipt


@dataclass(kw_only=True)
class PreflightOptions:
    """Gateway connection and verification policy for one deployment check."""

    api_key: str | None = field(default=None, repr=False)
    base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL
    headers: Mapping[str, str] | None = field(default=None, repr=False)
    max_retries: int = 0
    e2ee: bool = False
    e2ee_version: E2eeVersion = 4
    model_key_mode: Literal['ephemeral'] | None = None
    ohttp: bool = False
    signing_algo: SigningAlgo = 'ed25519'
    golden_measurements: bool | GoldenMeasurementsVerifier = False
    gateway_verification: GatewayVerificationOptions | None = None
    model_verification: ModelVerificationOptions | None = None
    #: Deprecated: use ``model_verification.policy.deployment``.
    deployment_policy: DeploymentPolicy | None = None


@dataclass(kw_only=True)
class InferenceOptions(PreflightOptions):
    """One verified request. Supply a fresh receipt to verify the response later."""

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


def validate_options(options: PreflightOptions) -> None:
    validate_retries(options.max_retries)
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
