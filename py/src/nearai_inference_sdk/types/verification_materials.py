"""Caller-supplied materials for local verification."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, kw_only=True)
class IntelPcsResponse:
    body: bytes
    headers: Mapping[str, str]


@dataclass(frozen=True, kw_only=True)
class IntelTdxCollateral:
    pck_crl: IntelPcsResponse
    tcb_info: IntelPcsResponse
    qe_identity: IntelPcsResponse
    root_ca_crl: bytes
    pck_certificate: IntelPcsResponse | None = None


@dataclass(frozen=True, kw_only=True)
class CpuVerificationMaterials:
    collateral: IntelTdxCollateral
    kind: Literal['intel'] = 'intel'


@dataclass(frozen=True, kw_only=True)
class GpuVerificationMaterials:
    # Exact request body sent to NRAS for this JWT.
    request_payload: str
    attestation_jwt: str
    # Obtain public keys independently from a trusted NVIDIA key source.
    trusted_jwks: Mapping[str, object]
    kind: Literal['nvidia'] = 'nvidia'


@dataclass(frozen=True, kw_only=True)
class GatewayVerificationMaterials:
    cpu: CpuVerificationMaterials


@dataclass(frozen=True, kw_only=True)
class ModelVerificationMaterials:
    cpu: CpuVerificationMaterials
    gpu: GpuVerificationMaterials | None = None
    compose_manager: CpuVerificationMaterials | None = None
