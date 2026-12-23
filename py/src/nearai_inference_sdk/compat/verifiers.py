"""Compatibility factories for the original hardware verifier names."""

from __future__ import annotations

from typing_extensions import deprecated

from ..hardware.intel import create_default_intel_cpu_verifier
from ..hardware.nvidia import NVIDIA_JWKS_URL, create_default_nvidia_gpu_verifier
from ..types.verification import IntelCpuVerifier, NvidiaGpuVerifier
from ..utils.consts import INTEL_PCCS_API_URL, NVIDIA_GPU_VERIFIER_API_URL


@deprecated('Use create_default_intel_cpu_verifier instead.')
def create_tdx_quote_verifier(
    pccs_url: str = INTEL_PCCS_API_URL,
) -> IntelCpuVerifier:
    return create_default_intel_cpu_verifier(pccs_url)


@deprecated('Use create_default_nvidia_gpu_verifier instead.')
def create_gpu_evidence_verifier(
    nras_url: str = NVIDIA_GPU_VERIFIER_API_URL,
    jwks_url: str = NVIDIA_JWKS_URL,
) -> NvidiaGpuVerifier:
    return create_default_nvidia_gpu_verifier(nras_url, jwks_url)
