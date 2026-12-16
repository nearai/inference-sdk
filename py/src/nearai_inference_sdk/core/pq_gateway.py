"""Verify opt-in gateway signatures independently of model receipts."""

import json
from dataclasses import dataclass
from hashlib import sha256, sha512
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mldsa


@dataclass(frozen=True)
class PQGatewayKey:
    """Gateway identity returned by verify_pq_gateway_binding."""

    _algorithm: str
    _address: str
    _key: mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey

    def verify_receipt(
        self, response_id: str, request: bytes, response: bytes, receipt: dict[str, Any]
    ) -> None:
        """Verify the original body bytes, including SSE framing when streaming."""
        text = json.dumps(
            [
                'nearai-gateway-receipt-v1',
                self._algorithm,
                self._address,
                response_id,
                sha256(request).hexdigest(),
                sha256(response).hexdigest(),
            ],
            separators=(',', ':'),
            ensure_ascii=False,
        )
        if (
            receipt.get('signature_kind') != 'gateway'
            or receipt.get('signing_algo') != self._algorithm
            or receipt.get('signing_address') != self._address
            or receipt.get('text') != text
        ):
            raise ValueError('Invalid gateway receipt')
        if not isinstance(receipt.get('signature'), str):
            raise TypeError('Missing gateway signature')
        self._key.verify(bytes.fromhex(receipt['signature']), text.encode())


def verify_pq_gateway_binding(
    *,
    algorithm: str,
    report: dict[str, Any],
    nonce: bytes,
    report_data: bytes,
    tls: bytes | None = None,
) -> PQGatewayKey:
    """Use authenticated quote data and the caller's nonce and optional SPKI digest."""
    if (
        algorithm not in ('ml-dsa-65', 'ml-dsa-87')
        or len(nonce) != 32
        or (tls is not None and len(tls) != 32)
    ):
        raise ValueError('Invalid gateway binding parameters')
    if not isinstance(report.get('signing_public_key'), str):
        raise TypeError('Missing gateway signing public key')
    public = bytes.fromhex(report['signing_public_key'])
    address = sha512(public).hexdigest()
    expected = sha512(
        b'nearai-gateway-key-v1\0'
        + algorithm.encode()
        + b'\0'
        + public
        + (b'\0' if tls is None else b'\1' + tls)
        + nonce
    ).digest()
    if (
        report.get('signing_algo') != algorithm
        or report.get('signing_address') != address
        or report.get('request_nonce') != nonce.hex()
        or report.get('tls_cert_fingerprint') != (None if tls is None else tls.hex())
        or expected != report_data
    ):
        raise ValueError('Gateway quote binding mismatch')
    key_type = (
        mldsa.MLDSA65PublicKey if algorithm == 'ml-dsa-65' else mldsa.MLDSA87PublicKey
    )
    return PQGatewayKey(algorithm, address, key_type.from_public_bytes(public))


async def verify_pq_gateway_attestation(
    *,
    algorithm: str,
    report: dict[str, Any],
    nonce: bytes,
    tls: bytes | None = None,
    policy=None,
    verifiers=None,
) -> PQGatewayKey:
    """Authenticate a Gateway quote before binding its receipt key."""
    from typing import Literal

    from ..schemas import CloudGatewayAttestationSchema
    from ..types.attestation_common import SigningIdentity
    from .attestation_common import verify_advertised_report_data
    from .cloud_api import _map_gateway_attestation
    from .deployment_verifier import run_deployment_verifier
    from .dstack_attestation import (
        VerifiedDstackQuote,
        verify_dstack_deployment,
        verify_tdx_quote,
    )

    class Report(CloudGatewayAttestationSchema):
        signing_algo: Literal['ml-dsa-65', 'ml-dsa-87']

    raw = Report.model_validate(report)
    evidence = _map_gateway_attestation(
        raw,
        'gateway',
        signer=SigningIdentity(
            signing_algo=raw.signing_algo, signing_address=raw.signing_address
        ),
    )
    quote = await verify_tdx_quote(
        raw.intel_quote, policy, verifiers.tdx_quote if verifiers else None
    )
    verify_advertised_report_data(raw.report_data, quote.report_data)
    key = verify_pq_gateway_binding(
        algorithm=algorithm,
        report=report,
        nonce=nonce,
        tls=tls,
        report_data=quote.report_data,
    )
    deployment = await verify_dstack_deployment(
        VerifiedDstackQuote(attestation=evidence, signer=evidence.signer, quote=quote)
    )
    await run_deployment_verifier(
        deployment, verifiers.deployment if verifiers else None
    )
    return key
