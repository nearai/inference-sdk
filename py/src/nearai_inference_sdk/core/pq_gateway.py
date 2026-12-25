"""ML-DSA binding and signature checks for Gateway evidence."""

import json
from hashlib import sha256, sha512

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from ..types.attestation_gateway import GatewayAttestation
from ..types.chat import CompletionSignature
from ..types.verification import GatewayClientBinding, GatewayTlsBinding
from ..utils.errors import verification_failure


def _key(report: GatewayAttestation):
    algorithm = report.signer.signing_algo
    try:
        public = bytes.fromhex(report.signing_public_key or '')
        if sha512(public).hexdigest() != report.signer.signing_address:
            raise ValueError('Key mismatch')
        if algorithm == 'ml-dsa-65':
            return mldsa.MLDSA65PublicKey.from_public_bytes(public)
        if algorithm == 'ml-dsa-87':
            return mldsa.MLDSA87PublicKey.from_public_bytes(public)
        raise ValueError('Unknown algorithm')
    except ValueError as exc:
        raise verification_failure('binding.report_data_mismatch') from exc


def verify_binding(
    report: GatewayAttestation, client: GatewayClientBinding, data: bytes
) -> GatewayTlsBinding:
    key = _key(report)
    tls = b'\x00'
    binding = GatewayTlsBinding(kind='none')
    if report.spki_fingerprint is not None or client.spki_fingerprint is not None:
        try:
            digest = bytes.fromhex(report.spki_fingerprint or '')
            if len(digest) != 32 or digest != bytes.fromhex(
                client.spki_fingerprint or ''
            ):
                raise ValueError('Peer mismatch')
        except ValueError as exc:
            raise verification_failure('binding.spki_fingerprint_mismatch') from exc
        tls = b'\x01' + digest
        binding = GatewayTlsBinding(kind='attested', spki_fingerprint=digest.hex())
    nonce = bytes.fromhex(client.nonce)
    expected = sha512(
        b'nearai-gateway-key-v1\0'
        + report.signer.signing_algo.encode()
        + b'\0'
        + key.public_bytes_raw()
        + tls
        + nonce
    ).digest()
    if len(nonce) != 32 or expected != data:
        raise verification_failure('binding.report_data_mismatch')
    return binding


def verify_receipt(
    report: GatewayAttestation,
    response_id: str | None,
    request: bytes,
    response: bytes,
    signature: CompletionSignature,
) -> None:
    if not response_id or not response_id.strip():
        raise verification_failure(
            'input.invalid', {'field': 'response_id', 'reason': 'required'}
        )
    if signature.signer != report.signer:
        raise verification_failure('signature.signer_mismatch')
    text = json.dumps(
        [
            'nearai-gateway-receipt-v1',
            report.signer.signing_algo,
            report.signer.signing_address,
            response_id,
            sha256(request).hexdigest(),
            sha256(response).hexdigest(),
        ],
        separators=(',', ':'),
        ensure_ascii=False,
    )
    if signature.signed_text != text:
        raise verification_failure(
            'signature.payload_mismatch',
            {'source': 'signed_payload', 'reason': 'text_mismatch'},
        )
    key = _key(report)
    try:
        key.verify(bytes.fromhex(signature.signature), text.encode())
    except (InvalidSignature, ValueError) as exc:
        raise verification_failure(
            'signature.invalid', {'signingAlgo': report.signer.signing_algo}
        ) from exc
