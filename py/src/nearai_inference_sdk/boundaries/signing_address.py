"""Validate signing addresses before making requests or matching signatures."""

from __future__ import annotations

from ..types.attestation_common import SigningAlgo, signing_address_size
from ..utils.common import hex_to_bytes
from ..utils.errors import VerificationError, api_failure


def validate_signing_address(
    address: str,
    algorithm: SigningAlgo | None,
    field: str,
) -> bytes:
    try:
        address_bytes = hex_to_bytes(address, field)
    except VerificationError as error:
        raise api_failure(
            'api.invalid_input', {'field': field, 'reason': 'invalid_hex'}
        ) from error
    if algorithm is None:
        valid_lengths = (20, 32, 64)
        expected = 'a 20-, 32- or 64-byte hexadecimal signing address'
    else:
        expected_length = signing_address_size(algorithm)
        valid_lengths = (expected_length,)
        expected = f'{expected_length}-byte hexadecimal signing address'
    if len(address_bytes) not in valid_lengths:
        raise api_failure(
            'api.invalid_input',
            {
                'field': field,
                'reason': 'wrong_length',
                'expected': expected,
                'actual': f'{len(address_bytes)} bytes',
            },
        )
    return address_bytes
