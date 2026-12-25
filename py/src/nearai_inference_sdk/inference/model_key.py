"""Model public keys shared by routing and encrypted inference."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec
from nacl import bindings

from ..types.attestation_common import SigningAlgo
from ..utils.common import hex_to_bytes
from ..utils.errors import verification_failure


@dataclass(frozen=True, kw_only=True)
class ModelKey:
    """A model public key for routing and optional request encryption."""

    signing_algo: SigningAlgo
    public_key: str


def canonical_public_key_bytes(key: ModelKey) -> bytes:
    """Validate the key and include the uncompressed point prefix for ECDSA."""
    public = hex_to_bytes(key.public_key, 'replyPublicKey')
    if key.signing_algo == 'ecdsa':
        if len(public) == 64:
            public = b'\x04' + public
        if len(public) != 65 or public[0] != 4:
            raise verification_failure('e2ee.model_public_key_invalid')
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public)
        return public
    bindings.crypto_sign_ed25519_pk_to_curve25519(public)
    return public


def model_key_pin(key: ModelKey) -> str:
    """Encode the routing key without the ECDSA point prefix."""
    public = canonical_public_key_bytes(key)
    if key.signing_algo == 'ecdsa':
        public = public[1:]
    return public.hex()
