"""Apply caller policies to authenticated deployment evidence."""

from collections.abc import Awaitable, Callable
from copy import deepcopy
from dataclasses import replace

from ..types.inference_client import (
    DeploymentPolicy,
    GatewayVerificationPolicy,
    ModelVerificationPolicy,
)
from ..types.verification import (
    GatewayAttestationPolicy,
    GatewayAttestationVerifiers,
    GatewayDeploymentPolicy,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    TcbPolicy,
)
from ..utils.common import maybe_await
from ..utils.errors import verification_failure

type _DeploymentCheck = Callable[[MeasuredDeployment], Awaitable[None] | None]


def split_gateway_policy(
    policy: GatewayAttestationPolicy | None,
) -> tuple[GatewayAttestationPolicy | None, GatewayDeploymentPolicy | None]:
    if isinstance(policy, GatewayVerificationPolicy):
        return replace(policy, deployment=None), policy.deployment
    return policy, None


def split_model_policy(
    policy: ModelAttestationPolicy | None, legacy_policy: DeploymentPolicy | None
) -> tuple[ModelAttestationPolicy | None, tuple[DeploymentPolicy, ...]]:
    # Preserve the previous policy while callers migrate to the nested field.
    checks = []
    if legacy_policy is not None:
        checks.append(legacy_policy)
    if isinstance(policy, ModelVerificationPolicy) and policy.deployment is not None:
        checks.append(policy.deployment)
        policy = replace(policy, deployment=None)
    return policy, tuple(checks)


def validate_attestation_policy(policy: TcbPolicy | None) -> None:
    if (
        isinstance(policy, (GatewayVerificationPolicy, ModelVerificationPolicy))
        and policy.deployment is not None
    ):
        raise verification_failure(
            'input.invalid',
            {'field': 'policy.deployment', 'reason': 'unsupported_policy'},
        )


async def check_deployment(
    deployment: MeasuredDeployment, policy: _DeploymentCheck | None
) -> None:
    if policy is None:
        return
    try:
        # Callbacks may retain mutable Manager actions used later by Golden.
        await maybe_await(policy(deepcopy(deployment)))
    except Exception as error:
        raise verification_failure('policy.deployment_rejected', cause=error) from error


def legacy_deployment(
    verifiers: GatewayAttestationVerifiers | ModelAttestationVerifiers | None,
) -> _DeploymentCheck | None:
    return verifiers.deployment if verifiers is not None else None
