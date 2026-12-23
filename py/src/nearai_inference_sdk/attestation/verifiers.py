"""Resolve hardware defaults once per client or standalone verification."""

from dataclasses import replace

from ..hardware.amd import create_default_amd_cpu_verifier
from ..hardware.intel import create_default_intel_cpu_verifier
from ..hardware.nvidia import create_default_nvidia_gpu_verifier
from ..types.verification import (
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GpuVerifiers,
    ModelAttestationVerifiers,
    NvidiaGpuVerifier,
)


def cpu_verifiers(
    verifiers: GatewayAttestationVerifiers | ModelAttestationVerifiers,
) -> CpuVerifiers:
    cpu = verifiers.cpu if verifiers.cpu is not None else CpuVerifiers()
    if cpu.intel is None and verifiers.tdx_quote is not None:
        return replace(cpu, intel=verifiers.tdx_quote)
    return cpu


def nvidia_verifier(verifiers: ModelAttestationVerifiers) -> NvidiaGpuVerifier | None:
    if verifiers.gpu is not None and verifiers.gpu.nvidia is not None:
        return verifiers.gpu.nvidia
    return verifiers.gpu_evidence


def has_hardware_verifiers(
    verifiers: GatewayAttestationVerifiers | ModelAttestationVerifiers,
) -> bool:
    cpu = cpu_verifiers(verifiers)
    if cpu.intel is not None or cpu.amd is not None:
        return True
    return (
        isinstance(verifiers, ModelAttestationVerifiers)
        and nvidia_verifier(verifiers) is not None
    )


def create_client_verifiers(
    gateway: GatewayAttestationVerifiers | None,
    model: ModelAttestationVerifiers | None,
) -> tuple[GatewayAttestationVerifiers, ModelAttestationVerifiers]:
    gateway = gateway if gateway is not None else GatewayAttestationVerifiers()
    model = model if model is not None else ModelAttestationVerifiers()
    gateway_cpu = cpu_verifiers(gateway)
    model_cpu = cpu_verifiers(model)
    nvidia = nvidia_verifier(model)
    # Share only the default Intel verifier. A custom one belongs to its role.
    if gateway_cpu.intel is None or model_cpu.intel is None:
        intel = create_default_intel_cpu_verifier()
        if gateway_cpu.intel is None:
            gateway = replace(gateway, cpu=replace(gateway_cpu, intel=intel))
        if model_cpu.intel is None:
            model_cpu = replace(model_cpu, intel=intel)
    if model_cpu.amd is None:
        model_cpu = replace(model_cpu, amd=create_default_amd_cpu_verifier())
    if nvidia is None:
        nvidia = create_default_nvidia_gpu_verifier()
    return gateway, replace(model, cpu=model_cpu, gpu=GpuVerifiers(nvidia=nvidia))
