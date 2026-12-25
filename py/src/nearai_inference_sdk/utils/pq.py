"""Load the optional cryptography APIs only when using a PQ profile."""

from hashlib import sha512

from ..types.attestation_common import SigningIdentity
from .errors import verification_failure

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError as exc:
    raise ImportError(
        'Install nearai-inference-sdk[pq] to use post-quantum profiles'
    ) from exc

__all__ = ['mldsa', 'mlkem']


def signing_key(signer: SigningIdentity, public_key: str | None):
    algorithm = signer.signing_algo
    try:
        public = bytes.fromhex(public_key or '')
        if sha512(public).hexdigest() != signer.signing_address:
            raise ValueError('Key mismatch')
        if algorithm == 'ml-dsa-65':
            return mldsa.MLDSA65PublicKey.from_public_bytes(public)
        if algorithm == 'ml-dsa-87':
            return mldsa.MLDSA87PublicKey.from_public_bytes(public)
        raise ValueError('Unknown algorithm')
    except ValueError as exc:
        raise verification_failure('binding.report_data_mismatch') from exc
