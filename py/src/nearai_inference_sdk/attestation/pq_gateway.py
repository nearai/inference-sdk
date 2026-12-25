"""ML-DSA binding and signature checks for Gateway evidence."""

from hashlib import sha512

from ..types.attestation_gateway import GatewayAttestation
from ..types.verification import GatewayClientBinding, GatewayTlsBinding
from ..utils.errors import verification_failure
from ..utils.pq import signing_key


def verify_binding(
    report: GatewayAttestation, client: GatewayClientBinding, data: bytes
) -> GatewayTlsBinding:
    key = signing_key(report.signer, report.signing_public_key)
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
