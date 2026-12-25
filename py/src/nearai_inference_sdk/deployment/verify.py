"""Deployment verification without a client or retained sessions."""

from ..client.deployments import Sessions
from ..inference.options import VerifyDeploymentOptions
from ..types.inference_client import AttestationVerificationResult


async def verify_deployment(
    model: str,
    *,
    options: VerifyDeploymentOptions | None = None,
    force_refresh: bool = False,
) -> AttestationVerificationResult:
    """Check a deployment without sending a prompt or retaining its session."""
    sessions = Sessions(options or VerifyDeploymentOptions(), 0)
    try:
        return await sessions.verify_deployment(model, force_refresh=force_refresh)
    finally:
        await sessions.aclose()
