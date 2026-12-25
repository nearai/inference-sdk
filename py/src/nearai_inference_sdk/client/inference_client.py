"""Gateway client with per-model sessions and response lookup by ID."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal, Self

import httpx
import httpx2
from typing_extensions import deprecated

from ..compat.systemone import InferenceSystemOne
from ..golden.verifier import GoldenMeasurementsVerifier
from ..inference.execute import Inference
from ..inference.options import (
    DEFAULT_CACHE_TIME_TO_LIVE_MS,
    ClientOptions,
    cache_seconds,
)
from ..providers.httpx2 import _create_httpx2_client
from ..transport.retry import validate_retries
from ..types.attestation_common import SigningAlgo
from ..types.cloud_api import DEFAULT_NEAR_AI_CLOUD_BASE_URL
from ..types.e2ee import E2eeVersion
from ..types.inference_client import (
    AttestationVerificationResult,
    DeploymentPolicy,
    GatewayVerificationOptions,
    ModelVerificationOptions,
)
from .calls import _Calls
from .deployments import Sessions
from .receipts import Receipts
from .target import client_target


class InferenceClient(_Calls):
    """Reuse verified deployments and response receipts across Gateway requests."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL,
        headers: Mapping[str, str] | None = None,
        max_retries: int = 0,
        e2ee: bool = False,
        e2ee_version: E2eeVersion = 4,
        model_key_mode: Literal['ephemeral'] | None = None,
        ohttp: bool = False,
        signing_algo: SigningAlgo = 'ed25519',
        attestation_cache_time_to_live_ms: float = DEFAULT_CACHE_TIME_TO_LIVE_MS,
        response_cache_time_to_live_ms: float = DEFAULT_CACHE_TIME_TO_LIVE_MS,
        golden_measurements: bool | GoldenMeasurementsVerifier = False,
        gateway_verification: GatewayVerificationOptions | None = None,
        model_verification: ModelVerificationOptions | None = None,
        deployment_policy: DeploymentPolicy | None = None,
    ) -> None:
        """``deployment_policy`` is deprecated. Use ``model_verification.policy.deployment``."""
        options = ClientOptions(
            api_key=api_key,
            base_url=base_url,
            headers=headers,
            max_retries=max_retries,
            e2ee=e2ee,
            e2ee_version=e2ee_version,
            model_key_mode=model_key_mode,
            ohttp=ohttp,
            signing_algo=signing_algo,
            golden_measurements=golden_measurements,
            gateway_verification=gateway_verification,
            model_verification=model_verification,
            deployment_policy=deployment_policy,
        )
        self._sessions = Sessions(
            options,
            cache_seconds(
                'attestation_cache_time_to_live_ms', attestation_cache_time_to_live_ms
            ),
        )
        self._receipts = Receipts(
            cache_seconds(
                'response_cache_time_to_live_ms', response_cache_time_to_live_ms
            )
        )
        super().__init__(
            Inference(self._sessions.options, self._start_request), self._receipts
        )
        self.base_url = self._inference.base_url

    def _start_request(self):
        return client_target(self._sessions, self._receipts)

    def with_options(self, *, max_retries: int) -> _Calls:
        """Override inference retries for these calls only."""
        # Provider adapters use the owner's verified connections and receipt store.
        return _Calls(
            Inference(
                self._sessions.options,
                self._start_request,
                max_retries=validate_retries(max_retries),
            ),
            self._receipts,
        )

    @property
    @deprecated('Use client.system_one() instead.', category=None)
    def systemone(self) -> InferenceSystemOne:
        return InferenceSystemOne(self._inference)

    @property
    def http_client(self) -> httpx.AsyncClient:
        """An independently closable HTTPX adapter for an external SDK."""
        return self._inference.http_client()

    @property
    def httpx2_client(self) -> httpx2.AsyncClient:
        return _create_httpx2_client(self.send)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._receipts.aclose()
        await self._sessions.aclose()

    async def verify_deployment(
        self, model: str, *, force_refresh: bool = False
    ) -> AttestationVerificationResult:
        return await self._sessions.verify_deployment(
            model, force_refresh=force_refresh
        )

    @deprecated('Use client.verify_deployment() instead.', category=None)
    async def verify(
        self, model: str, *, force_refresh: bool = False
    ) -> AttestationVerificationResult:
        return await self.verify_deployment(model, force_refresh=force_refresh)

    def clear_response_cache(self) -> None:
        self._receipts.clear()
