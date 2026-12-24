"""Field encryption and reply-key binding for the Gateway E2EE protocols."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Literal

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl import bindings
from nacl.signing import SigningKey

from ..types.attestation_common import SigningAlgo
from ..types.e2ee import E2eeModelKey, ModelKey
from ..utils.common import hex_to_bytes
from ..utils.errors import verification_failure

_ZERO_SHARED_SECRET = b'\x00' * 32


@dataclass(frozen=True, kw_only=True)
class Ed25519E2eeClientKeyPair:
    public_key: str
    x25519_secret_key: bytes
    signing_algo: Literal['ed25519'] = 'ed25519'


@dataclass(frozen=True, kw_only=True)
class EcdsaE2eeClientKeyPair:
    public_key: str
    private_key: ec.EllipticCurvePrivateKey
    signing_algo: Literal['ecdsa'] = 'ecdsa'


type E2eeClientKeyPair = Ed25519E2eeClientKeyPair | EcdsaE2eeClientKeyPair


def create_e2ee_client_key_pair(
    signing_algo: SigningAlgo = 'ed25519',
) -> E2eeClientKeyPair:
    """Create a fresh response key; never reuse it between Chat requests."""

    if signing_algo == 'ecdsa':
        private_key = ec.generate_private_key(ec.SECP256K1())
        return EcdsaE2eeClientKeyPair(
            public_key=_ecdsa_public_bytes(private_key)[1:].hex(),
            private_key=private_key,
        )
    key = SigningKey.generate()
    return Ed25519E2eeClientKeyPair(
        public_key=bytes(key.verify_key).hex(),
        x25519_secret_key=bytes(key.to_curve25519_private_key()),
    )


def canonical_e2ee_public_key(key: E2eeModelKey) -> tuple[int, bytes]:
    """Return `(suite_id, canonical_public_key_bytes)` for v3/v4 AAD."""
    public = hex_to_bytes(key.public_key, 'replyPublicKey')
    if key.signing_algo == 'ecdsa':
        if len(public) == 64:
            public = b'\x04' + public
        if len(public) != 65 or public[0] != 4:
            raise verification_failure('e2ee.model_public_key_invalid')
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public)
        return 1, public
    bindings.crypto_sign_ed25519_pk_to_curve25519(public)
    return 2, public


def model_key_pin(key: ModelKey) -> str:
    """Encode the routing key without the ECDSA point prefix used in AAD."""
    _, public = canonical_e2ee_public_key(key)
    if key.signing_algo == 'ecdsa':
        public = public[1:]
    return public.hex()


def build_e2ee_request_aad(reply_key: E2eeModelKey) -> bytes:
    """Build the canonical reply-key prefix for v3 field AAD."""
    suite, public = canonical_e2ee_public_key(reply_key)
    return b'nearai-e2ee-request-v3' + bytes([suite]) + public


def e2ee_field_aad(aad: bytes, field: str) -> bytes:
    """Append the fixed protocol field label to a v3 request's AAD prefix."""
    return aad + b'\0' + field.encode('ascii') if aad else aad


def derive_hkdf_sha256(
    ikm: bytes, salt: bytes | None, info: bytes, length: int = 32
) -> bytes:
    """Derive a key with HKDF-SHA256."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(
        ikm
    )


def symmetric_nonce_bytes(signing_algo: SigningAlgo) -> int:
    """Return the symmetric AEAD nonce length for the selected suite."""
    return 12 if signing_algo == 'ecdsa' else 24


def encrypt_e2ee_symmetric(
    signing_algo: SigningAlgo,
    key: bytes,
    plaintext: bytes,
    aad: bytes = b'',
    *,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt with the suite's symmetric AEAD and return `(nonce, ciphertext_with_tag)`."""
    expected_nonce_len = symmetric_nonce_bytes(signing_algo)
    actual_nonce = (
        nonce if nonce is not None else secrets.token_bytes(expected_nonce_len)
    )
    if len(key) != 32 or len(actual_nonce) != expected_nonce_len:
        raise ValueError('Invalid symmetric E2EE key or nonce length')
    if signing_algo == 'ecdsa':
        return actual_nonce, AESGCM(key).encrypt(actual_nonce, plaintext, aad)
    return (
        actual_nonce,
        bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            plaintext, aad, actual_nonce, key
        ),
    )


def decrypt_e2ee_symmetric(
    signing_algo: SigningAlgo,
    key: bytes,
    nonce: bytes,
    ciphertext_with_tag: bytes,
    field: str,
    aad: bytes = b'',
) -> bytes:
    """Decrypt with the suite's symmetric AEAD."""
    expected_nonce_len = symmetric_nonce_bytes(signing_algo)
    if (
        len(key) != 32
        or len(nonce) != expected_nonce_len
        or len(ciphertext_with_tag) < 16
    ):
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    try:
        if signing_algo == 'ecdsa':
            return AESGCM(key).decrypt(nonce, ciphertext_with_tag, aad)
        return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            ciphertext_with_tag, aad, nonce, key
        )
    except Exception as cause:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': field}, cause=cause
        ) from cause


def encrypt_e2ee_bytes_with_shared_secret(
    plaintext: bytes, model_key: E2eeModelKey, aad: bytes = b''
) -> tuple[str, bytes]:
    """Encrypt raw bytes for a quote-bound model key and return `(ciphertext_hex, shared_secret)`."""

    public_key = hex_to_bytes(model_key.public_key, 'modelSigningPublicKey')
    if model_key.signing_algo == 'ecdsa':
        if len(public_key) == 64:
            public_key = b'\x04' + public_key
        if len(public_key) != 65 or public_key[0] != 4:
            raise verification_failure('e2ee.model_public_key_invalid')
        try:
            recipient = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(), public_key
            )
        except ValueError as cause:
            raise verification_failure('e2ee.model_public_key_invalid', cause=cause)
        ephemeral = ec.generate_private_key(ec.SECP256K1())
        # ECDH returns the shared point's X coordinate, as in the server protocol.
        shared_secret = ephemeral.exchange(ec.ECDH(), recipient)
        key = _derive_key(shared_secret, b'ecdsa_encryption')
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
        return (
            _ecdsa_public_bytes(ephemeral) + nonce + ciphertext
        ).hex(), shared_secret

    try:
        recipient = bindings.crypto_sign_ed25519_pk_to_curve25519(public_key)
    except (ValueError, RuntimeError) as cause:
        raise verification_failure('e2ee.model_public_key_invalid', cause=cause)
    ephemeral_secret = secrets.token_bytes(32)
    ephemeral_public = bindings.crypto_scalarmult_base(ephemeral_secret)
    shared_secret = bindings.crypto_scalarmult(ephemeral_secret, recipient)
    if shared_secret == _ZERO_SHARED_SECRET:
        raise verification_failure('e2ee.model_public_key_invalid')
    key = _derive_key(shared_secret, b'ed25519_encryption')
    nonce = secrets.token_bytes(24)
    ciphertext = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        plaintext, aad, nonce, key
    )
    return (ephemeral_public + nonce + ciphertext).hex(), shared_secret


def encrypt_e2ee_bytes(
    plaintext: bytes, model_key: E2eeModelKey, aad: bytes = b''
) -> str:
    """Encrypt raw bytes for a quote-bound model public key."""
    ciphertext, _ = encrypt_e2ee_bytes_with_shared_secret(plaintext, model_key, aad)
    return ciphertext


def decrypt_e2ee_bytes_with_shared_secret(
    ciphertext: str, client_key_pair: E2eeClientKeyPair, field: str, aad: bytes = b''
) -> tuple[bytes, bytes]:
    """Decrypt raw bytes produced by the selected E2EE protocol and return `(plaintext, shared_secret)`."""

    try:
        envelope = hex_to_bytes(ciphertext, field)
        if isinstance(client_key_pair, EcdsaE2eeClientKeyPair):
            if len(envelope) < 65 + 12 + 16 or envelope[0] != 4:
                raise ValueError('Invalid ECDSA envelope')
            ephemeral = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(), envelope[:65]
            )
            shared_secret = client_key_pair.private_key.exchange(ec.ECDH(), ephemeral)
            key = _derive_key(shared_secret, b'ecdsa_encryption')
            return (
                AESGCM(key).decrypt(envelope[65:77], envelope[77:], aad),
                shared_secret,
            )
        if len(envelope) < 32 + 24 + 16:
            raise ValueError('Invalid Ed25519 envelope')
        shared_secret = bindings.crypto_scalarmult(
            client_key_pair.x25519_secret_key, envelope[:32]
        )
        if shared_secret == _ZERO_SHARED_SECRET:
            raise ValueError('Non-contributory X25519 shared secret')
        key = _derive_key(shared_secret, b'ed25519_encryption')
        return (
            bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                envelope[56:], aad, envelope[32:56], key
            ),
            shared_secret,
        )
    except Exception as cause:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': field}, cause=cause
        ) from cause


def decrypt_e2ee_bytes(
    ciphertext: str, client_key_pair: E2eeClientKeyPair, field: str, aad: bytes = b''
) -> bytes:
    """Decrypt raw bytes produced by the selected E2EE protocol."""
    plaintext, _ = decrypt_e2ee_bytes_with_shared_secret(
        ciphertext, client_key_pair, field, aad
    )
    return plaintext


def encrypt_e2ee_text(plaintext: str, model_key: E2eeModelKey, aad: bytes = b'') -> str:
    """Encrypt a UTF-8 field for a quote-bound model public key."""
    return encrypt_e2ee_bytes(plaintext.encode('utf-8'), model_key, aad)


def decrypt_e2ee_text(
    ciphertext: str, client_key_pair: E2eeClientKeyPair, field: str, aad: bytes = b''
) -> str:
    """Decrypt a server field, reporting which field failed authentication."""

    # Empty encrypted fields are represented by an empty string on the wire.
    if ciphertext == '':
        return ''
    try:
        return decrypt_e2ee_bytes(ciphertext, client_key_pair, field, aad).decode(
            'utf-8'
        )
    except Exception as cause:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': field}, cause=cause
        ) from cause


def _derive_key(shared_secret: bytes, info: bytes) -> bytes:
    return derive_hkdf_sha256(shared_secret, None, info, 32)


def _ecdsa_public_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
