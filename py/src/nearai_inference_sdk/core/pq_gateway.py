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
