"""Caller-supplied collateral for Gateway and model attestations."""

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
class AmdSnpCollateral:
    """Raw KDS bodies. Supply VCEK and chain only for reports without certificates."""

    crl: bytes
    vcek: bytes | None = None
    chain: bytes | None = None


@dataclass(frozen=True, kw_only=True)
class CpuCollateral:
    collateral: IntelTdxCollateral | AmdSnpCollateral
    kind: Literal['intel', 'amd'] = 'intel'


@dataclass(frozen=True, kw_only=True)
class GpuCollateral:
    # Exact request body sent to NRAS for this JWT.
    request_payload: str
    attestation_jwt: str
    # Obtain public keys independently from a trusted NVIDIA key source.
    trusted_jwks: Mapping[str, object]
    kind: Literal['nvidia'] = 'nvidia'


@dataclass(frozen=True, kw_only=True)
class GatewayCollateral:
    cpu: CpuCollateral


@dataclass(frozen=True, kw_only=True)
class ModelCollateral:
    cpu: CpuCollateral
    gpu: GpuCollateral | None = None
    compose_manager: CpuCollateral | None = None
