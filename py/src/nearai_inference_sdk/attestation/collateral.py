"""Prepare evidence-specific inputs for later offline verification."""

from typing import NamedTuple

from ..hardware.amd import (
    AmdSnpCollateralParams,
    fetch_amd_collateral,
    snp_collateral_paths,
)
from ..hardware.intel import (
    IntelCollateralParams,
    fetch_intel_collateral,
    parse_intel_collateral_params,
)
from ..hardware.nvidia import (
    NVIDIA_JWKS_URL,
    decode_nvidia_payload_nonce,
    fetch_nvidia_collateral,
)
from ..types.attestation_gateway import GatewayAttestation
from ..types.attestation_model import ModelAttestation
from ..types.collateral import GatewayCollateral, ModelCollateral
from ..types.verification import GatewayClientBinding, ModelClientBinding
from ..utils.common import gather_cancel_on_error
from ..utils.consts import (
    AMD_KDS_API_URL,
    INTEL_PCCS_API_URL,
    NVIDIA_GPU_VERIFIER_API_URL,
)
from ..utils.errors import verification_failure
from .bindings import verify_reported_nonce
from .cpu import _prepare


class ModelCollateralParams(NamedTuple):
    cpu: IntelCollateralParams | AmdSnpCollateralParams
    compose_manager: IntelCollateralParams | None


def parse_model_cpu_collateral_params(
    model: ModelAttestation,
) -> IntelCollateralParams | AmdSnpCollateralParams:
    """Read the model CPU lookup parameters without parsing the manager quote."""
    proof = _prepare(model.dstack_attestation)
    if proof is not None and proof['kind'] == 'sev-snp':
        return snp_collateral_paths(proof['report'], proof['cert_chain'])
    return parse_intel_collateral_params(
        model.intel_quote if proof is None else proof['quote']
    )


def parse_model_collateral_params(model: ModelAttestation) -> ModelCollateralParams:
    """Read unverified CPU and manager lookup parameters without fetching collateral."""
    cpu = parse_model_cpu_collateral_params(model)
    manager = model.compose_manager_attestation
    return ModelCollateralParams(
        cpu,
        parse_intel_collateral_params(manager.intel_quote)
        if manager is not None
        else None,
    )


def model_intel_quote(model: ModelAttestation) -> str:
    """Read the unverified TDX quote for Intel collateral lookup."""
    proof = _prepare(model.dstack_attestation)
    if proof is None:
        return model.intel_quote
    if proof['kind'] != 'tdx':
        raise verification_failure(
            'input.invalid', {'field': 'collateral.cpu', 'reason': 'invalid_collateral'}
        )
    return proof['quote']


async def fetch_gateway_collateral(
    attestation: GatewayAttestation,
    client_binding: GatewayClientBinding,
    *,
    pccs_url: str = INTEL_PCCS_API_URL,
) -> GatewayCollateral:
    """Fetch Gateway materials. Authenticate them with verify_gateway_attestation."""
    verify_reported_nonce(attestation.nonce, client_binding.nonce)
    return GatewayCollateral(
        cpu=await fetch_intel_collateral(attestation.intel_quote, pccs_url)
    )


async def fetch_model_collateral(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    *,
    pccs_url: str = INTEL_PCCS_API_URL,
    kds_url: str = AMD_KDS_API_URL,
    nras_url: str = NVIDIA_GPU_VERIFIER_API_URL,
    jwks_url: str = NVIDIA_JWKS_URL,
) -> ModelCollateral:
    """Fetch CPU, Manager and GPU materials. Use an independently trusted JWKS URL."""
    nonce = client_binding.nonce
    manager = attestation.compose_manager_attestation
    payload = attestation.nvidia_payload
    verify_reported_nonce(attestation.nonce, nonce)
    if manager is not None:
        verify_reported_nonce(manager.nonce, nonce, 'composeManagerAttestation')
    if payload is not None:
        verify_reported_nonce(
            decode_nvidia_payload_nonce(payload), nonce, 'nvidiaPayload'
        )

    proof = _prepare(attestation.dstack_attestation)

    async def cpu():
        if proof is not None and proof['kind'] == 'sev-snp':
            return await fetch_amd_collateral(
                proof['report'], proof['cert_chain'], kds_url
            )
        quote = attestation.intel_quote if proof is None else proof['quote']
        return await fetch_intel_collateral(quote, pccs_url)

    async def compose_manager():
        if manager is not None:
            return await fetch_intel_collateral(manager.intel_quote, pccs_url)

    async def gpu():
        if payload is not None:
            return await fetch_nvidia_collateral(payload, nonce, nras_url, jwks_url)

    model, manager_materials, graphics = await gather_cancel_on_error(
        cpu(), compose_manager(), gpu()
    )
    return ModelCollateral(cpu=model, compose_manager=manager_materials, gpu=graphics)
