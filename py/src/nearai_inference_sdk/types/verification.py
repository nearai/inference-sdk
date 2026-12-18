"""Verification policies, callbacks, and verified results."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

from .attestation_common import SigningAlgo, SigningIdentity, TcbStatus
from .attestation_gateway import GatewayAttestation
from .attestation_model import ModelAttestation
from .compose_manager import VerifiedComposeManagerAttestation


@dataclass(frozen=True, kw_only=True)
class RuntimeMeasurements:
    snp_launch_measurement: str | None = None
    os_image_hash: str | None = None
    compose_hash: str | None = None


@dataclass(frozen=True, kw_only=True)
class MeasuredDeployment:
    app_compose: str
    runtime_measurements: RuntimeMeasurements
    compose_manager: VerifiedComposeManagerAttestation | None = None


@dataclass(frozen=True, kw_only=True)
class TdxQuoteVerificationResult:
    tcb_status: TcbStatus
    advisory_ids: tuple[str, ...]
    debug_enabled: bool
    report_data: bytes
    mr_config_id: bytes
    rt_mr3: bytes


type IntelCpuVerifier = Callable[
    [str], Awaitable[TdxQuoteVerificationResult] | TdxQuoteVerificationResult
]
type NvidiaGpuVerifier = Callable[[str], Awaitable[None] | None]
type DeploymentVerifier = Callable[[MeasuredDeployment], Awaitable[None] | None]

#: Deprecated: use ``IntelCpuVerifier``.
type TdxQuoteVerifier = IntelCpuVerifier
#: Deprecated: use ``NvidiaGpuVerifier``.
type GpuEvidenceVerifier = NvidiaGpuVerifier


@dataclass(frozen=True, kw_only=True)
class CpuVerifiers:
    intel: IntelCpuVerifier | None = None


@dataclass(frozen=True, kw_only=True)
class GpuVerifiers:
    nvidia: NvidiaGpuVerifier | None = None


@dataclass(frozen=True, kw_only=True)
class AttestationPolicy:
    accepted_tcb_statuses: tuple[TcbStatus, ...] | None = None


@dataclass(frozen=True, kw_only=True)
class ModelAttestationPolicy(AttestationPolicy):
    gpu_evidence: Literal['if-present', 'required'] = 'if-present'


@dataclass(frozen=True, kw_only=True)
class AttestationVerifiers:
    cpu: CpuVerifiers | None = None
    deployment: DeploymentVerifier | None = None
    #: Deprecated: use ``cpu.intel``.
    tdx_quote: IntelCpuVerifier | None = None

    def _intel_verifier(self) -> IntelCpuVerifier | None:
        if self.cpu is not None and self.cpu.intel is not None:
            return self.cpu.intel
        return self.tdx_quote

    def _has_hardware_verifiers(self) -> bool:
        return self._intel_verifier() is not None


@dataclass(frozen=True, kw_only=True)
class ModelAttestationVerifiers(AttestationVerifiers):
    gpu: GpuVerifiers | None = None
    #: Deprecated: use ``gpu.nvidia``.
    gpu_evidence: NvidiaGpuVerifier | None = None

    def _nvidia_verifier(self) -> NvidiaGpuVerifier | None:
        if self.gpu is not None and self.gpu.nvidia is not None:
            return self.gpu.nvidia
        return self.gpu_evidence

    def _has_hardware_verifiers(self) -> bool:
        return super()._has_hardware_verifiers() or self._nvidia_verifier() is not None


@dataclass(frozen=True, kw_only=True)
class ModelClientBinding:
    """Values supplied by the client for a model-attestation request."""

    nonce: str
    ephemeral_model: str | None = None
    ephemeral_signing_algo: SigningAlgo | None = None


@dataclass(frozen=True, kw_only=True)
class GatewayClientBinding:
    """Values supplied or observed by the client for a Gateway request."""

    nonce: str
    spki_fingerprint: str | None = None


@dataclass(frozen=True, kw_only=True)
class GatewayTlsBinding:
    kind: Literal['none', 'attested']
    spki_fingerprint: str | None = None


@dataclass(frozen=True, kw_only=True)
class VerifiedAttestationEvidence:
    signer: SigningIdentity
    tcb_status: TcbStatus
    advisory_ids: tuple[str, ...]
    deployment: MeasuredDeployment
    deployment_provenance: Literal['not_checked', 'verified']


@dataclass(frozen=True, kw_only=True)
class VerifiedModelAttestation(VerifiedAttestationEvidence):
    report: ModelAttestation
    gpu_evidence: Literal['not_provided', 'verified']
    signing_public_key: str | None = None


@dataclass(frozen=True, kw_only=True)
class VerifiedGatewayAttestation(VerifiedAttestationEvidence):
    report: GatewayAttestation
    tls_binding: GatewayTlsBinding


__all__ = [
    'AttestationPolicy',
    'AttestationVerifiers',
    'CpuVerifiers',
    'DeploymentVerifier',
    'GatewayClientBinding',
    'GatewayTlsBinding',
    'GpuEvidenceVerifier',
    'GpuVerifiers',
    'IntelCpuVerifier',
    'MeasuredDeployment',
    'ModelAttestationPolicy',
    'ModelAttestationVerifiers',
    'ModelClientBinding',
    'NvidiaGpuVerifier',
    'RuntimeMeasurements',
    'TdxQuoteVerificationResult',
    'TdxQuoteVerifier',
    'VerifiedAttestationEvidence',
    'VerifiedGatewayAttestation',
    'VerifiedModelAttestation',
]
