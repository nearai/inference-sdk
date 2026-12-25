"""Shared public attestation data types."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, get_args

ClassicalSigningAlgo = Literal['ecdsa', 'ed25519']
SigningAlgo = ClassicalSigningAlgo
CLASSICAL_ALGORITHMS = get_args(ClassicalSigningAlgo)


def signing_address_size(algorithm: SigningAlgo) -> int:
    match algorithm:
        case 'ecdsa':
            return 20
        case 'ed25519':
            return 32
        case _:
            raise ValueError('Unsupported signing algorithm')


TcbStatus = Literal[
    'UpToDate',
    'SWHardeningNeeded',
    'ConfigurationNeeded',
    'ConfigurationAndSWHardeningNeeded',
    'OutOfDate',
    'OutOfDateConfigurationNeeded',
    'TDRelaunchAdvised',
    'TDRelaunchAdvisedConfigurationNeeded',
    'Revoked',
    'Unknown',
]
SUPPORTED_TCB_STATUSES: frozenset[TcbStatus] = frozenset(get_args(TcbStatus))
AttestationEventLog = str | list[object]


@dataclass(frozen=True, kw_only=True)
class SigningIdentity:
    """The public key identity advertised by evidence or a signature."""

    signing_algo: SigningAlgo
    signing_address: str


@dataclass(frozen=True, kw_only=True)
class AttestationEvidence:
    """Fields shared by raw model and Gateway evidence."""

    nonce: str
    signer: SigningIdentity
    intel_quote: str
    event_log: AttestationEventLog
    app_compose: str
    vm_config: str | None = None
