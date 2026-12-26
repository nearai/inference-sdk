"""Independent options for deployment verification and standalone inference."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Literal

import httpx

from ..attestation.deployment import legacy_deployment
from ..cloud_api.connection import _validate_base_url
from ..encryption.model_key import (
    ModelKey,
    PqModelKey,
    RoutingKey,
    model_key_pin,
    resolve_key_mode,
)
from ..golden.verifier import (
    GoldenMeasurementsVerifier,
    create_default_golden_measurements_verifier,
)
from ..response.receipt import ResponseReceipt
from ..transport.retry import validate_retries
from ..types.attestation_common import CLASSICAL_ALGORITHMS, SigningAlgo, is_pq
from ..types.cloud_api import DEFAULT_NEAR_AI_CLOUD_BASE_URL
from ..types.e2ee import E2eeVersion
from ..types.inference_client import (
    DeploymentPolicy,
    GatewayVerificationOptions,
    ModelVerificationOptions,
)
from ..utils.errors import VerificationError, api_failure, verification_failure


@dataclass(kw_only=True)
class _ConnectionOptions:
    api_key: str | None = field(default=None, repr=False)
    base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL
    headers: Mapping[str, str] | None = field(default=None, repr=False)
    max_retries: int = 0


@dataclass(kw_only=True)
class VerifyDeploymentOptions(_ConnectionOptions):
    """Gateway connection and verification policy for one deployment check."""

    model_key_mode: Literal['ephemeral'] | None = None
    ohttp: bool = False
    signing_algo: SigningAlgo = 'ed25519'
    golden_measurements: bool | GoldenMeasurementsVerifier = False
    gateway_verification: GatewayVerificationOptions | None = None
    model_verification: ModelVerificationOptions | None = None


@dataclass(kw_only=True)
class ClientOptions(VerifyDeploymentOptions):
    e2ee: bool = False
    e2ee_version: E2eeVersion = 4
    #: Deprecated: use ``model_verification.policy.deployment``.
    deployment_policy: DeploymentPolicy | None = None


@dataclass(kw_only=True)
class _StandaloneConnection(_ConnectionOptions):
    signing_algo: SigningAlgo | None = None
    http_client: httpx.AsyncClient | None = field(default=None, repr=False)
    receipt: ResponseReceipt | None = None


@dataclass(kw_only=True)
class StandaloneOptions(_StandaloneConnection):
    model_key: RoutingKey | None = None
    e2ee: bool = False
    e2ee_version: E2eeVersion = 4
    model_key_mode: Literal['ephemeral'] | None = None


@dataclass(kw_only=True)
class ChatCompletionOptions(StandaloneOptions):
    """Send Chat Completions with optional E2EE and model key pinning."""


@dataclass(kw_only=True)
class EmbeddingOptions(_StandaloneConnection):
    """Send Embeddings with optional E2EE v4 and a verified routing key."""

    model_key: RoutingKey | None = None
    e2ee: bool = False


@dataclass(kw_only=True)
class ImageGenerationOptions(_StandaloneConnection):
    """Generate images with optional E2EE v4 and a verified routing key."""

    model_key: RoutingKey | None = None
    e2ee: bool = False


@dataclass(kw_only=True)
class ResponseOptions(_StandaloneConnection):
    """Send Responses with optional model key pinning."""

    model_key: ModelKey | None = None


@dataclass(kw_only=True)
class MessageOptions(_StandaloneConnection):
    """Send Messages with a Gateway receipt and no model key."""


@dataclass(kw_only=True)
class SystemOneOptions(_StandaloneConnection):
    """Send a System One decision with optional model key pinning."""

    model_key: ModelKey | None = None


type InferenceOptions = (
    ChatCompletionOptions
    | EmbeddingOptions
    | ImageGenerationOptions
    | ResponseOptions
    | MessageOptions
    | SystemOneOptions
)
type RequestOptions = ClientOptions | StandaloneOptions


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


def standalone_options(options: InferenceOptions | None) -> StandaloneOptions:
    if options is None:
        return request_options(StandaloneOptions())
    if isinstance(options, StandaloneOptions):
        return request_options(options)
    key = None if isinstance(options, MessageOptions) else options.model_key
    return request_options(
        StandaloneOptions(
            api_key=options.api_key,
            signing_algo=options.signing_algo,
            base_url=options.base_url,
            headers=options.headers,
            max_retries=options.max_retries,
            http_client=options.http_client,
            receipt=options.receipt,
            model_key=key,
            e2ee=isinstance(options, (EmbeddingOptions, ImageGenerationOptions))
            and options.e2ee,
        )
    )


def requires_model_evidence(options: VerifyDeploymentOptions) -> bool:
    checks = options.model_verification
    if checks and (checks.policy is not None or legacy_deployment(checks.verifiers)):
        return True
    if isinstance(options, ClientOptions) and (
        options.e2ee or options.deployment_policy
    ):
        return True
    return (
        options.model_key_mode is not None or options.golden_measurements is not False
    )


def request_options[T: VerifyDeploymentOptions | StandaloneOptions](options: T) -> T:
    """Snapshot connection settings before the first request or retry."""
    validate_retries(options.max_retries)
    if isinstance(options, VerifyDeploymentOptions):
        _validate_deployment_options(options)
    url = _validate_base_url(options.base_url).rstrip('/') + '/'
    headers = httpx.Headers(options.headers)
    if options.api_key is not None:
        headers['authorization'] = f'Bearer {options.api_key}'
        headers.pop('api-key', None)
    snapshot = replace(options, base_url=url, headers=headers)
    if isinstance(snapshot, StandaloneOptions) and snapshot.model_key is not None:
        if (
            snapshot.signing_algo is not None
            and snapshot.signing_algo != snapshot.model_key.signing_algo
        ):
            raise api_failure(
                'api.invalid_input',
                {'field': 'signing_algo', 'reason': 'unsupported_value'},
            )
        snapshot.signing_algo = snapshot.model_key.signing_algo
        snapshot.model_key_mode = resolve_key_mode(
            snapshot.model_key, snapshot.model_key_mode, 'model_key_mode'
        )
    if is_pq(snapshot.signing_algo):
        from ..utils import pq  # noqa: F401

        if isinstance(snapshot, ClientOptions) and snapshot.e2ee:
            snapshot.model_key_mode = 'ephemeral'
        if (
            isinstance(snapshot, VerifyDeploymentOptions)
            and not snapshot.model_key_mode
            and requires_model_evidence(snapshot)
        ):
            raise verification_failure('policy.model_attestation_required')
    elif snapshot.signing_algo not in CLASSICAL_ALGORITHMS and not (
        isinstance(snapshot, StandaloneOptions) and snapshot.signing_algo is None
    ):
        raise api_failure(
            'api.invalid_input',
            {'field': 'signing_algo', 'reason': 'unsupported_value'},
        )
    if isinstance(snapshot, (ClientOptions, StandaloneOptions)):
        _validate_e2ee(snapshot)
    if isinstance(snapshot, StandaloneOptions):
        snapshot.model_key = _standalone_model_key(snapshot)
    return snapshot


def _standalone_model_key(options: StandaloneOptions) -> RoutingKey | None:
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
    if isinstance(key, PqModelKey):
        return key
    if key.signing_algo not in CLASSICAL_ALGORITHMS:
        raise verification_failure('e2ee.model_public_key_invalid')
    try:
        pin = model_key_pin(key)
    except (RuntimeError, ValueError, VerificationError) as error:
        raise verification_failure(
            'e2ee.model_public_key_invalid', cause=error
        ) from error
    return replace(key, public_key=pin)


def _validate_e2ee(options: RequestOptions) -> None:
    if is_pq(options.signing_algo) and options.e2ee_version != 4:
        raise api_failure(
            'api.invalid_input',
            {'field': 'e2ee_version', 'reason': 'unsupported_value', 'expected': '4'},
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


def _validate_deployment_options(options: VerifyDeploymentOptions) -> None:
    if options.model_key_mode not in (None, 'ephemeral'):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'model_key_mode',
                'reason': 'unsupported_value',
                'expected': 'ephemeral',
            },
        )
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
