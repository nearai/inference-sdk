"""Verification policies, callbacks, and verified results."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Literal

from .attestation_common import GatewaySigningAlgo, SigningIdentity, TcbStatus
from .attestation_gateway import GatewayAttestation
from .attestation_model import ModelAttestation
from .compose_manager import VerifiedComposeManagerAttestation


@dataclass(frozen=True, kw_only=True)
class RuntimeMeasurements:
    snp_launch_measurement: str | None = None
    os_image_hash: str | None = None
    compose_hash: str | None = None
    app_id: str | None = None
    mr_kms: str | None = None
    instance_id: str | None = None


@dataclass(frozen=True, kw_only=True)
class MeasuredDeployment:
    app_compose: str
    runtime_measurements: RuntimeMeasurements
    compose_manager: VerifiedComposeManagerAttestation | None = None


@dataclass(frozen=True, kw_only=True)
class TdxBootMeasurements:
    """TDX boot registers used to match a Golden Measurements catalog."""

    mr_td: bytes
    rt_mr0: bytes
    rt_mr1: bytes
    rt_mr2: bytes


@dataclass(frozen=True, kw_only=True)
class TdxQuoteVerificationResult:
    tcb_status: TcbStatus
    advisory_ids: tuple[str, ...]
    debug_enabled: bool
    report_data: bytes
    mr_config_id: bytes
    rt_mr3: bytes
    boot_measurements: TdxBootMeasurements | None = None


@dataclass(frozen=True, kw_only=True)
class SnpReportEvidence:
    """Raw SEV-SNP report and any certificates included in the envelope."""

    report: bytes
    cert_chain: list[bytes] = field(default_factory=list)


@dataclass(frozen=True, kw_only=True)
class SnpReportVerificationResult:
    """Authenticated SNP report data (64), host data (32) and measurement (48 bytes)."""

    report_data: bytes
    host_data: bytes
    measurement: bytes


type IntelCpuVerifier = Callable[
    [str], Awaitable[TdxQuoteVerificationResult] | TdxQuoteVerificationResult
]
type AmdCpuVerifier = Callable[
    [SnpReportEvidence],
    Awaitable[SnpReportVerificationResult] | SnpReportVerificationResult,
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
    amd: AmdCpuVerifier | None = None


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

    def _cpu_verifiers(self) -> CpuVerifiers:
        cpu = self.cpu if self.cpu is not None else CpuVerifiers()
        if cpu.intel is None and self.tdx_quote is not None:
            return CpuVerifiers(intel=self.tdx_quote, amd=cpu.amd)
        return cpu

    def _has_hardware_verifiers(self) -> bool:
        cpu = self._cpu_verifiers()
        return cpu.intel is not None or cpu.amd is not None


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
    ephemeral_signing_algo: GatewaySigningAlgo | None = None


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
    boot_measurements: TdxBootMeasurements | None = None


@dataclass(frozen=True, kw_only=True)
class VerifiedModelAttestation(VerifiedAttestationEvidence):
    report: ModelAttestation
    gpu_evidence: Literal['not_provided', 'verified']
    signing_public_key: str | None = None
    model_key_id: str | None = None


@dataclass(frozen=True, kw_only=True)
class VerifiedGatewayAttestation(VerifiedAttestationEvidence):
    report: GatewayAttestation
    tls_binding: GatewayTlsBinding


__all__ = [
    'AmdCpuVerifier',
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
    'SnpReportEvidence',
    'SnpReportVerificationResult',
    'TdxBootMeasurements',
    'TdxQuoteVerificationResult',
    'TdxQuoteVerifier',
    'VerifiedAttestationEvidence',
    'VerifiedGatewayAttestation',
    'VerifiedModelAttestation',
]
