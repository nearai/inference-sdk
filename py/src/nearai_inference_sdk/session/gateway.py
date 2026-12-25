"""Authenticate the Gateway before sending credentials or selecting a model key."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from copy import deepcopy
from dataclasses import dataclass, replace
from functools import partial
from time import time

import httpx

from ..attestation.deployment import (
    check_deployment,
    split_gateway_policy,
)
from ..attestation.gateway import verify_gateway_attestation
from ..attestation.ohttp import verify_ohttp_key_config
from ..cloud_api.connection import CloudApiConnection
from ..inference.model_key import ModelKey, PqModelKey, RoutingKey
from ..inference.options import VerifyDeploymentOptions
from ..transport.ohttp import create_ohttp_client
from ..types.attestation_common import is_pq
from ..types.chat import CompletionSignature
from ..types.inference_client import (
    DeploymentEvidence,
    GatewayVerificationOptions,
    ModelVerificationOptions,
)
from ..types.verification import VerifiedGatewayAttestation, VerifiedModelAttestation
from ..utils.errors import (
    ApiError,
    VerificationError,
    error_from_failure,
    verification_failure,
)
from .candidates import collect_verified_models, route_for, select_candidate


@dataclass
class Session:
    http_client: httpx.AsyncClient
    fetch_signature: Callable[[str], Awaitable[CompletionSignature]]
    evidence: DeploymentEvidence
    selected: VerifiedModelAttestation | None = None
    ohttp_key_config: bytes | None = None
    ephemeral: bool = False
    alternatives: tuple[VerifiedModelAttestation, ...] = ()

    @property
    def missing_key(self) -> bool:
        return bool(self.evidence.models) and self.selected is None

    def require_model_key(self):
        if self.missing_key:
            error = verification_failure('e2ee.model_public_key_required')
            error.partial_result = deepcopy(self.evidence)
            raise error

    @property
    def model_key(self) -> RoutingKey | None:
        if self.selected is None or self.selected.signing_public_key is None:
            return None
        algorithm = self.selected.signer.signing_algo
        if is_pq(algorithm):
            assert (
                self.selected.report.encryption_public_key
                and self.selected.model_key_id
            )
            return PqModelKey(
                signing_algo=algorithm,
                public_key=self.selected.signing_public_key,
                encryption_public_key=self.selected.report.encryption_public_key,
                model_key_id=self.selected.model_key_id,
            )
        return ModelKey(
            signing_algo=algorithm,
            public_key=self.selected.signing_public_key,
            key_mode='ephemeral' if self.ephemeral else 'standard',
        )

    def next_candidate(self) -> Session | None:
        if not self.alternatives:
            return None
        selected, alternatives = select_candidate(
            self.alternatives, ephemeral=self.ephemeral
        )
        evidence = self.evidence
        if selected.model_key_id:
            evidence = replace(evidence, models=(selected,))
        return replace(
            self, evidence=evidence, selected=selected, alternatives=alternatives
        )


async def authenticate_gateway(
    cloud: CloudApiConnection,
    options: VerifyDeploymentOptions,
    checks: GatewayVerificationOptions,
) -> tuple[VerifiedGatewayAttestation, str | None]:
    fetched = await cloud.fetch_gateway_attestation(
        signing_algo=options.signing_algo,
        include_spki_fingerprint=checks.include_spki_fingerprint,
    )
    hardware, deployment_policy = split_gateway_policy(checks.policy)
    gateway = await verify_gateway_attestation(
        fetched.attestation,
        fetched.client_binding,
        policy=hardware,
        verifiers=checks.verifiers,
    )
    if gateway.signer.signing_algo != options.signing_algo:
        raise verification_failure('signature.signer_mismatch')
    fingerprint = (
        fetched.client_binding.spki_fingerprint
        if checks.include_spki_fingerprint
        else None
    )
    if checks.include_spki_fingerprint and fingerprint is None:
        raise verification_failure('binding.spki_fingerprint_required')
    await check_deployment(gateway.deployment, deployment_policy)
    return gateway, fingerprint


async def establish_session(
    model: str,
    options: VerifyDeploymentOptions,
    cloud: CloudApiConnection,
    gateway_checks: GatewayVerificationOptions,
    model_checks: ModelVerificationOptions,
    connect: Callable[[str | None], Awaitable[httpx.AsyncClient]],
) -> Session:
    gateway, pin = await authenticate_gateway(cloud, options, gateway_checks)
    models: list[VerifiedModelAttestation] = []
    try:
        ohttp_key = None
        if options.ohttp:
            proof = gateway.report.ohttp_attestation
            if proof is None:
                raise verification_failure('ohttp.attestation_required')
            ohttp_key = verify_ohttp_key_config(proof, gateway.signer)
        client = await connect(pin)
        pinned = cloud._with_http_client(client)
        inference = client
        if ohttp_key is not None:
            inference = create_ohttp_client(
                ohttp_key,
                base_url=options.base_url,
                http_client=client,
                forwarded_headers=tuple(options.headers or ()),
            )
        signature = partial(
            pinned.fetch_completion_signature,
            signing_algo=options.signing_algo,
            pq_model=is_pq(options.signing_algo)
            and options.model_key_mode == 'ephemeral',
        )
        await collect_verified_models(pinned, model, options, model_checks, models)
        evidence = DeploymentEvidence(
            gateway=gateway, models=tuple(models), verified_at=int(time() * 1000)
        )
        selected, alternatives = route_for(evidence.models, options)
        if selected is not None and selected.model_key_id:
            evidence = replace(evidence, models=(selected,))
        return Session(
            inference,
            signature,
            evidence,
            selected=selected,
            ohttp_key_config=ohttp_key,
            ephemeral=options.model_key_mode == 'ephemeral',
            alternatives=alternatives,
        )
    except (ApiError, VerificationError) as error:
        # A shared verifier may raise the same exception for different models.
        own = error_from_failure(error.failure, cause=error.cause)
        own.partial_result = DeploymentEvidence(
            gateway=gateway, models=tuple(models), verified_at=int(time() * 1000)
        )
        raise own from error.__cause__
