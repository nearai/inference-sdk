"""Verify model reports and choose the signing key for a Gateway session."""

from __future__ import annotations

import random
from functools import partial

from ..attestation.deployment import (
    check_deployment,
    split_model_policy,
)
from ..attestation.model import verify_model_attestation
from ..cloud_api.connection import CloudApiConnection
from ..cloud_api.metadata import (
    get_model_attestation_capabilities,
    supports_near_model_attestation,
)
from ..inference.options import (
    ClientOptions,
    VerifyDeploymentOptions,
    requires_model_evidence,
)
from ..types.attestation_common import is_pq
from ..types.inference_client import ModelVerificationOptions
from ..types.verification import VerifiedModelAttestation
from ..utils.errors import ApiError, VerificationError, verification_failure


async def collect_verified_models(
    cloud: CloudApiConnection,
    model: str,
    options: VerifyDeploymentOptions,
    checks: ModelVerificationOptions,
    verified: list[VerifiedModelAttestation],
) -> None:
    if is_pq(options.signing_algo):
        if options.model_key_mode is None:
            return
    elif not supports_near_model_attestation(
        await get_model_attestation_capabilities(cloud, model)
    ):
        if requires_model_evidence(options):
            raise verification_failure('policy.model_attestation_required')
        return

    client = options if isinstance(options, ClientOptions) else None
    hardware, deployment_policies = split_model_policy(
        checks.policy, client.deployment_policy if client else None
    )
    fetched = await cloud.fetch_model_attestations(
        model,
        signing_algo=options.signing_algo,
        key_mode=options.model_key_mode,
    )
    if not fetched.attestations:
        raise verification_failure('policy.model_attestation_required')

    rejection = None
    collateral_error = None
    for report in fetched.attestations:
        try:
            result = await verify_model_attestation(
                report,
                fetched.client_binding,
                policy=hardware,
                verifiers=checks.verifiers,
            )
            for policy in deployment_policies:
                await check_deployment(result.deployment, partial(policy, model))
            verified.append(result)
        except (ApiError, VerificationError) as error:
            # Standard reports must all pass. Ephemeral replicas are independent.
            if options.model_key_mode != 'ephemeral':
                raise
            # Missing PQ collateral is a fallback, never a reason to hide a rejection.
            if (
                is_pq(options.signing_algo)
                and error.failure.code == 'quote.collateral_unavailable'
                and error.retryable
            ):
                collateral_error = collateral_error or error
            else:
                rejection = rejection or error
    failure = rejection or collateral_error
    if not verified and failure is not None:
        raise failure


def select_candidate(
    candidates: tuple[VerifiedModelAttestation, ...], *, ephemeral: bool
) -> tuple[VerifiedModelAttestation, tuple[VerifiedModelAttestation, ...]]:
    if not candidates:
        raise verification_failure('e2ee.model_public_key_required')
    selected = (
        random.choice(candidates)
        if ephemeral and len(candidates) > 1
        else candidates[0]
    )
    alternatives = (
        tuple(
            item
            for item in candidates
            if (item.model_key_id or item.signing_public_key)
            != (selected.model_key_id or selected.signing_public_key)
        )
        if ephemeral
        else ()
    )
    return selected, alternatives


def route_for(
    models: tuple[VerifiedModelAttestation, ...],
    options: VerifyDeploymentOptions,
) -> tuple[VerifiedModelAttestation | None, tuple[VerifiedModelAttestation, ...]]:
    if not models:
        return None, ()
    eligible = tuple(
        item
        for item in models
        if item.signer.signing_algo == options.signing_algo
        and item.signing_public_key is not None
    )
    if (
        not eligible
        and options.model_key_mode is None
        and any(item.signer.signing_algo == options.signing_algo for item in models)
    ):
        return None, ()
    return select_candidate(eligible, ephemeral=options.model_key_mode == 'ephemeral')
