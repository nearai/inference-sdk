"""Verification policies, callbacks, and verified results."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Literal

from typing_extensions import deprecated

from .attestation_common import SigningAlgo, SigningIdentity, TcbStatus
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
type GatewayDeploymentPolicy = Callable[[MeasuredDeployment], Awaitable[None] | None]

#: Deprecated: use the deployment callback on a verification policy.
type DeploymentVerifier = GatewayDeploymentPolicy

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
class TcbPolicy:
    """Filter Intel TCB results. SEV-SNP maps successful verification to UpToDate."""

    accepted_tcb_statuses: tuple[TcbStatus, ...] | None = None


@dataclass(frozen=True, kw_only=True)
class GatewayAttestationPolicy(TcbPolicy):
    """TCB policy for a Gateway attestation."""


@dataclass(frozen=True, kw_only=True)
class ModelAttestationPolicy(TcbPolicy):
    gpu_evidence: Literal['if-present', 'required'] = 'if-present'


@deprecated('Use GatewayAttestationPolicy instead.', category=None)
class AttestationPolicy(GatewayAttestationPolicy):
    pass


@dataclass(frozen=True, kw_only=True)
class GatewayAttestationVerifiers:
    cpu: CpuVerifiers | None = None
    #: Deprecated: use ``GatewayVerificationPolicy.deployment``.
    deployment: DeploymentVerifier | None = None
    #: Deprecated: use ``cpu.intel``.
    tdx_quote: IntelCpuVerifier | None = None


@dataclass(frozen=True, kw_only=True)
class ModelAttestationVerifiers:
    cpu: CpuVerifiers | None = None
    gpu: GpuVerifiers | None = None
    #: Deprecated: use ``ModelVerificationPolicy.deployment``.
    deployment: DeploymentVerifier | None = None
    #: Deprecated: use ``cpu.intel``.
    tdx_quote: IntelCpuVerifier | None = None
    #: Deprecated: use ``gpu.nvidia``.
    gpu_evidence: NvidiaGpuVerifier | None = None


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
    """SEV-SNP reports UpToDate and no advisories for compatibility."""

    signer: SigningIdentity
    tcb_status: TcbStatus
    advisory_ids: tuple[str, ...]
    deployment: MeasuredDeployment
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
    'CpuVerifiers',
    'DeploymentVerifier',
    'GatewayAttestationPolicy',
    'GatewayAttestationVerifiers',
    'GatewayClientBinding',
    'GatewayDeploymentPolicy',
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
