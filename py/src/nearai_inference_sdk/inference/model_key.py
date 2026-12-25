"""Model public keys shared by routing and encrypted inference."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from cryptography.hazmat.primitives.asymmetric import ec
from nacl import bindings

from ..types.attestation_common import ClassicalSigningAlgo, PqSigningAlgo, is_pq
from ..utils.common import hex_to_bytes
from ..utils.errors import api_failure, verification_failure


@dataclass(frozen=True, kw_only=True)
class ModelKey:
    """A model public key for routing and optional request encryption."""

    signing_algo: ClassicalSigningAlgo
    public_key: str
    key_mode: Literal['standard', 'ephemeral'] | None = None


@dataclass(frozen=True, kw_only=True)
class PqModelKey:
    """An ephemeral ML-DSA signing key and X-Wing encryption key from one report."""

    signing_algo: PqSigningAlgo
    public_key: str
    encryption_public_key: str
    model_key_id: str
    key_mode: Literal['ephemeral'] = 'ephemeral'


type RoutingKey = ModelKey | PqModelKey


def resolve_key_mode(
    key: RoutingKey, explicit: Literal['ephemeral'] | None, field: str = 'key_mode'
) -> Literal['ephemeral'] | None:
    """A manual key may omit the mode. A verified key fixes it at selection."""
    if isinstance(key, PqModelKey) and (
        key.key_mode != 'ephemeral' or not is_pq(key.signing_algo)
    ):
        raise verification_failure('e2ee.model_public_key_invalid')
    if key.key_mode not in (None, 'standard', 'ephemeral') or (
        explicit is not None and (explicit != 'ephemeral' or key.key_mode == 'standard')
    ):
        raise api_failure(
            'api.invalid_input', {'field': field, 'reason': 'unsupported_value'}
        )
    return 'ephemeral' if explicit or key.key_mode == 'ephemeral' else None


def canonical_public_key_bytes(key: ModelKey) -> bytes:
    """Validate the key and include the uncompressed point prefix for ECDSA."""
    if is_pq(key.signing_algo):
        raise verification_failure('e2ee.model_public_key_invalid')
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
