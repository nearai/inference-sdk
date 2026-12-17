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


type TdxQuoteVerifier = Callable[
    [str], Awaitable[TdxQuoteVerificationResult] | TdxQuoteVerificationResult
]
type GpuEvidenceVerifier = Callable[[str], Awaitable[None] | None]
type DeploymentVerifier = Callable[[MeasuredDeployment], Awaitable[None] | None]


@dataclass(frozen=True, kw_only=True)
class AttestationPolicy:
    accepted_tcb_statuses: tuple[TcbStatus, ...] | None = None


@dataclass(frozen=True, kw_only=True)
class ModelAttestationPolicy(AttestationPolicy):
    gpu_evidence: Literal['if-present', 'required'] = 'if-present'


@dataclass(frozen=True, kw_only=True)
class AttestationVerifiers:
    tdx_quote: TdxQuoteVerifier | None = None
    deployment: DeploymentVerifier | None = None


@dataclass(frozen=True, kw_only=True)
class ModelAttestationVerifiers(AttestationVerifiers):
    gpu_evidence: GpuEvidenceVerifier | None = None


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
    boot_measurements: TdxBootMeasurements | None = None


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
    'DeploymentVerifier',
    'GatewayClientBinding',
    'GatewayTlsBinding',
    'GpuEvidenceVerifier',
    'MeasuredDeployment',
    'ModelAttestationPolicy',
    'ModelAttestationVerifiers',
    'ModelClientBinding',
    'RuntimeMeasurements',
    'TdxBootMeasurements',
    'TdxQuoteVerificationResult',
    'TdxQuoteVerifier',
    'VerifiedAttestationEvidence',
    'VerifiedGatewayAttestation',
    'VerifiedModelAttestation',
]
