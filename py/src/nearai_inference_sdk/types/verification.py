"""Verification policies, callbacks, and verified results."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal, NotRequired, TypedDict

from .attestation_common import SigningAlgo, SigningIdentity, TcbStatus
from .attestation_gateway import GatewayAttestation
from .attestation_model import ModelAttestation
from .compose_manager import VerifiedComposeManagerAttestation


@dataclass(frozen=True, kw_only=True)
class RuntimeMeasurements:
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


type TdxQuoteVerifier = Callable[
    [str], Awaitable[TdxQuoteVerificationResult] | TdxQuoteVerificationResult
]
type GpuEvidenceVerifier = Callable[[str], Awaitable[None] | None]
type DeploymentVerifier = Callable[[MeasuredDeployment], Awaitable[None] | None]


@dataclass(frozen=True, kw_only=True)
class AttestationPolicy:
    accepted_tcb_statuses: tuple[TcbStatus, ...] | None = None


class SnpLaunch(TypedDict):
    measurement: str
    os_image_hash: str
    compose_hash: str


class MinimumTcb(TypedDict):
    cpuid: str
    bootloader: int
    tee: int
    snp: int
    microcode: int
    fmc: NotRequired[int]


class SnpPolicy(TypedDict):
    launches: list[SnpLaunch]
    minimum_tcbs: list[MinimumTcb]


@dataclass(frozen=True, kw_only=True)
class ModelAttestationPolicy(AttestationPolicy):
    snp: SnpPolicy | None = None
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
    'TdxQuoteVerificationResult',
    'TdxQuoteVerifier',
    'VerifiedAttestationEvidence',
    'VerifiedGatewayAttestation',
    'VerifiedModelAttestation',
]
