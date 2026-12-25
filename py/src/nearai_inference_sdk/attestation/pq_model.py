"""Key binding for the v4 post-quantum profiles."""

from hashlib import sha512

from ..types.attestation_model import ModelAttestation
from ..types.verification import ModelClientBinding
from ..utils.common import hex_to_bytes
from ..utils.errors import verification_failure


def _model_binding(
    algorithm: str, model: str, encryption: bytes, signing: bytes
) -> tuple[bytes, str]:
    """Encode authenticated public keys and compute their v4 routing pin."""
    match algorithm:
        case 'ml-dsa-65':
            suite, size = 3, 1952
        case 'ml-dsa-87':
            suite, size = 4, 2592
        case _:
            raise ValueError('Unsupported PQ signing algorithm')

    name = model.encode()
    if (
        not name
        or len(name) > 0xFFFFFFFF
        or len(encryption) != 1216
        or len(signing) != size
    ):
        raise ValueError('Invalid PQ model binding inputs')

    data = (
        f'nearai-ephemeral-xwing-{algorithm}-model-key-v1\0'.encode()
        + encryption
        + signing
        + len(name).to_bytes(4, 'big')
        + name
    )
    digest = sha512(b'nearai-e2ee-bundle-v1\0' + data).digest()
    return data, (bytes([suite]) + digest).hex()


def _verify_model_binding(
    *,
    algorithm: str,
    model: str,
    encryption: bytes,
    signing: bytes,
    nonce: bytes,
    report_data: bytes,
    tls: bytes | None = None,
) -> str:
    """Return the routing pin after checking an authenticated quote's report data."""
    if len(nonce) != 32 or (tls is not None and len(tls) != 32):
        raise ValueError('Invalid PQ model binding inputs')
    data, pin = _model_binding(algorithm, model, encryption, signing)
    fingerprint = b'\x00' if tls is None else b'\x01' + tls
    if sha512(data + fingerprint + nonce).digest() != report_data:
        raise ValueError('PQ model binding mismatch')

    return pin


def verify_model_keys(
    report: ModelAttestation, client: ModelClientBinding, data: bytes
) -> tuple[str, str]:
    signer = report.signer
    if (
        not client.ephemeral_model
        or report.reported_model_name != client.ephemeral_model
        or report.key_mode != 'ephemeral'
        or client.ephemeral_signing_algo != signer.signing_algo
        or not report.encryption_public_key
        or not report.signing_public_key
    ):
        raise verification_failure('binding.model_public_key_mismatch')
    signing = hex_to_bytes(report.signing_public_key, 'attestation.signing_public_key')
    if sha512(signing).hexdigest() != signer.signing_address:
        raise verification_failure('binding.model_public_key_mismatch')
    try:
        pin = _verify_model_binding(
            algorithm=signer.signing_algo,
            model=client.ephemeral_model,
            signing=signing,
            encryption=hex_to_bytes(
                report.encryption_public_key, 'attestation.encryption_public_key'
            ),
            nonce=bytes.fromhex(client.nonce),
            report_data=data,
        )
    except ValueError as exc:
        raise verification_failure('binding.model_public_key_mismatch') from exc
    return signing.hex(), pin
