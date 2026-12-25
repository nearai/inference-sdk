"""Padme framing for E2EE v4 request and response bodies."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ...utils.errors import verification_failure

E2EE_V4_REQUEST_MIN_PAD_BLOCK = 256
E2EE_V4_RESPONSE_MIN_PAD_BLOCK = 64
E2EE_V4_REQUEST_NONCE_BYTES = 16
_REQUEST_FRAME_VERSION = 4
_REQUEST_FRAME_HEADER_BYTES = 1 + 8 + E2EE_V4_REQUEST_NONCE_BYTES + 4
_RESPONSE_FRAME_HEADER_BYTES = 4


def padme_len(length: int) -> int:
    """Compute the monotonic Padme bucket length for `length`."""
    if length < 0:
        raise ValueError('padme_len requires a non-negative integer')
    if length <= 1:
        return length
    e = length.bit_length() - 1
    s = e.bit_length()
    z = e - s
    if z <= 0:
        return length
    mask = (1 << z) - 1
    return (length + mask) & ~mask


def padded_frame_len(unpadded_len: int, min_block: int) -> int:
    """Round `unpadded_len` up to a Padme bucket aligned to `min_block`."""
    padded = max(padme_len(unpadded_len), min_block)
    return ((padded + min_block - 1) // min_block) * min_block


def encode_e2ee_v4_request_frame(
    client_unix_secs: int,
    request_nonce: bytes,
    inner_json_bytes: bytes,
) -> bytes:
    """Encode and Padme-pad a v4 request plaintext frame."""
    if len(request_nonce) != E2EE_V4_REQUEST_NONCE_BYTES:
        raise ValueError('request_nonce must be 16 bytes')
    raw = (
        struct.pack('>BQ', _REQUEST_FRAME_VERSION, client_unix_secs)
        + request_nonce
        + struct.pack('>I', len(inner_json_bytes))
        + inner_json_bytes
    )
    target = padded_frame_len(len(raw), E2EE_V4_REQUEST_MIN_PAD_BLOCK)
    return raw + b'\x00' * (target - len(raw))


@dataclass(frozen=True)
class DecodedE2eeV4RequestFrame:
    client_unix_secs: int
    request_nonce: bytes
    inner_json_bytes: bytes


def decode_e2ee_v4_request_frame(frame: bytes) -> DecodedE2eeV4RequestFrame:
    """Decode and strictly validate a v4 request plaintext frame (including canonical Padme length)."""
    if len(frame) < _REQUEST_FRAME_HEADER_BYTES or frame[0] != _REQUEST_FRAME_VERSION:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_request'}
        )
    client_unix_secs = struct.unpack_from('>Q', frame, 1)[0]
    request_nonce = frame[9:25]
    inner_len = struct.unpack_from('>I', frame, 25)[0]
    payload_end = _REQUEST_FRAME_HEADER_BYTES + inner_len
    if (
        inner_len == 0
        or payload_end > len(frame)
        or len(frame) != padded_frame_len(payload_end, E2EE_V4_REQUEST_MIN_PAD_BLOCK)
    ):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_request'}
        )
    pad_nonzero = 0
    for byte in frame[payload_end:]:
        pad_nonzero |= byte
    if pad_nonzero != 0:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_request'}
        )
    return DecodedE2eeV4RequestFrame(
        client_unix_secs=client_unix_secs,
        request_nonce=request_nonce,
        inner_json_bytes=frame[_REQUEST_FRAME_HEADER_BYTES:payload_end],
    )


def encode_e2ee_v4_response_frame(inner_json_bytes: bytes) -> bytes:
    """Encode and Padme-pad a v4 response plaintext frame."""
    raw = struct.pack('>I', len(inner_json_bytes)) + inner_json_bytes
    target = padded_frame_len(len(raw), E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
    return raw + b'\x00' * (target - len(raw))


def decode_e2ee_v4_response_frame(frame: bytes, field: str) -> bytes:
    """Decode and strictly validate a v4 response plaintext frame (including canonical Padme length)."""
    if len(frame) < _RESPONSE_FRAME_HEADER_BYTES:
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    inner_len = struct.unpack_from('>I', frame, 0)[0]
    payload_end = _RESPONSE_FRAME_HEADER_BYTES + inner_len
    if (
        inner_len == 0
        or payload_end > len(frame)
        or len(frame) != padded_frame_len(payload_end, E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
    ):
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    pad_nonzero = 0
    for byte in frame[payload_end:]:
        pad_nonzero |= byte
    if pad_nonzero != 0:
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    return frame[_RESPONSE_FRAME_HEADER_BYTES:payload_end]
