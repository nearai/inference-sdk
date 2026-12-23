"""Authenticate the Gateway before sending credentials or selecting a model key."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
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
from ..inference.options import PreflightOptions
from ..transport import pinned_tls
from ..transport.ohttp import create_ohttp_client
from ..types.attestation_common import SigningAlgo
from ..types.chat import CompletionSignature
from ..types.e2ee import E2eeModelKey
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
    ephemeral: bool = False
    alternatives: tuple[VerifiedModelAttestation, ...] = ()

    @property
    def model_key(self) -> E2eeModelKey | None:
        if self.selected is None:
            return None
        return E2eeModelKey(
            signing_algo=self.selected.signer.signing_algo,
            public_key=self.selected.signing_public_key,
        )

    def next_candidate(self) -> Session | None:
        if not self.alternatives:
            return None
        selected, alternatives = select_candidate(
            self.alternatives, ephemeral=self.ephemeral
        )
        return replace(self, selected=selected, alternatives=alternatives)


async def _standalone_signature(
    fingerprint: str | None,
    cloud: CloudApiConnection,
    signing_algo: SigningAlgo,
    completion_id: str,
) -> CompletionSignature:
    # The response stream has released its connection. Keep the original TLS pin.
    async with pinned_tls.open_gateway(fingerprint) as client:
        return await cloud._with_http_client(client).fetch_completion_signature(
            completion_id, signing_algo=signing_algo
        )


async def _authenticate(
    cloud: CloudApiConnection,
    options: PreflightOptions,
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
    options: PreflightOptions,
    cloud: CloudApiConnection,
    gateway_checks: GatewayVerificationOptions,
    model_checks: ModelVerificationOptions,
    connect: Callable[[str | None], Awaitable[httpx.AsyncClient]],
    *,
    standalone: bool,
) -> Session:
    gateway, pin = await _authenticate(cloud, options, gateway_checks)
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
        signature = (
            partial(_standalone_signature, pin, cloud, options.signing_algo)
            if standalone
            else partial(
                pinned.fetch_completion_signature, signing_algo=options.signing_algo
            )
        )
        await collect_verified_models(pinned, model, options, model_checks, models)
        evidence = DeploymentEvidence(
            gateway=gateway, models=tuple(models), verified_at=int(time() * 1000)
        )
        selected, alternatives = route_for(evidence.models, options)
        return Session(
            inference,
            signature,
            evidence,
            selected=selected,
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
