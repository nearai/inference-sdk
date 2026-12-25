//! Length prefixes and padding for E2EE v4 request and response frames.
use crate::{utils::errors::protocol, VerificationError};

pub(super) fn decryption_failed(msg: &str) -> VerificationError {
    protocol("e2ee.decryption_failed", msg)
}

pub(super) const E2EE_V4_REQUEST_MIN_PAD_BLOCK: usize = 256;
pub(super) const E2EE_V4_RESPONSE_MIN_PAD_BLOCK: usize = 64;
const REQUEST_FRAME_VERSION: u8 = 4;
const REQUEST_FRAME_HEADER_LEN: usize = 1 + 8 + 16 + 4;
const RESPONSE_FRAME_HEADER_LEN: usize = 4;

pub(super) fn padme_len(len: usize) -> usize {
    if len <= 1 {
        return len;
    }
    let e = (usize::BITS - 1 - len.leading_zeros()) as usize;
    let s = (usize::BITS - e.leading_zeros()) as usize;
    let z = e.saturating_sub(s);
    if z == 0 {
        return len;
    }
    let mask = (1usize << z) - 1;
    len.saturating_add(mask) & !mask
}

pub(super) fn padded_frame_len(unpadded_len: usize, min_block: usize) -> usize {
    let padded = padme_len(unpadded_len).max(min_block);
    padded.next_multiple_of(min_block)
}

pub(crate) fn encode_request_frame(
    client_unix_secs: u64,
    request_nonce: &[u8; 16],
    inner_json: &[u8],
) -> Result<Vec<u8>, VerificationError> {
    let inner_len = u32::try_from(inner_json.len())
        .map_err(|_| decryption_failed("request payload too large"))?;
    let unpadded = REQUEST_FRAME_HEADER_LEN
        .checked_add(inner_json.len())
        .ok_or_else(|| decryption_failed("request payload too large"))?;
    let target = padded_frame_len(unpadded, E2EE_V4_REQUEST_MIN_PAD_BLOCK);
    let mut out = vec![0u8; target];
    out[0] = REQUEST_FRAME_VERSION;
    out[1..9].copy_from_slice(&client_unix_secs.to_be_bytes());
    out[9..25].copy_from_slice(request_nonce);
    out[25..29].copy_from_slice(&inner_len.to_be_bytes());
    out[REQUEST_FRAME_HEADER_LEN..REQUEST_FRAME_HEADER_LEN + inner_json.len()]
        .copy_from_slice(inner_json);
    Ok(out)
}

#[cfg(test)]
pub(super) fn decode_request_frame(
    frame: &[u8],
) -> Result<(u64, [u8; 16], &[u8]), VerificationError> {
    if frame.len() < REQUEST_FRAME_HEADER_LEN || frame[0] != REQUEST_FRAME_VERSION {
        return Err(decryption_failed("invalid request frame header"));
    }
    let ts = u64::from_be_bytes(frame[1..9].try_into().unwrap());
    let nonce: [u8; 16] = frame[9..25].try_into().unwrap();
    let inner_len = u32::from_be_bytes(frame[25..29].try_into().unwrap()) as usize;
    let end = REQUEST_FRAME_HEADER_LEN
        .checked_add(inner_len)
        .ok_or_else(|| decryption_failed("invalid request frame length"))?;
    if inner_len == 0
        || end > frame.len()
        || frame.len() != padded_frame_len(end, E2EE_V4_REQUEST_MIN_PAD_BLOCK)
    {
        return Err(decryption_failed("invalid request frame bounds"));
    }
    let pad_nonzero = frame[end..].iter().fold(0u8, |acc, &b| acc | b);
    if pad_nonzero != 0 {
        return Err(decryption_failed("non-zero request padding"));
    }
    Ok((ts, nonce, &frame[REQUEST_FRAME_HEADER_LEN..end]))
}

#[cfg(test)]
pub(super) fn encode_response_frame(inner_json: &[u8]) -> Result<Vec<u8>, VerificationError> {
    let inner_len = u32::try_from(inner_json.len())
        .map_err(|_| decryption_failed("response payload too large"))?;
    let unpadded = RESPONSE_FRAME_HEADER_LEN
        .checked_add(inner_json.len())
        .ok_or_else(|| decryption_failed("response payload too large"))?;
    let target = padded_frame_len(unpadded, E2EE_V4_RESPONSE_MIN_PAD_BLOCK);
    let mut out = vec![0u8; target];
    out[0..4].copy_from_slice(&inner_len.to_be_bytes());
    out[RESPONSE_FRAME_HEADER_LEN..RESPONSE_FRAME_HEADER_LEN + inner_json.len()]
        .copy_from_slice(inner_json);
    Ok(out)
}

pub(super) fn decode_response_frame(frame: &[u8]) -> Result<&[u8], VerificationError> {
    if frame.len() < RESPONSE_FRAME_HEADER_LEN {
        return Err(decryption_failed("invalid response frame header"));
    }
    let inner_len = u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize;
    let end = RESPONSE_FRAME_HEADER_LEN
        .checked_add(inner_len)
        .ok_or_else(|| decryption_failed("invalid response frame length"))?;
    if inner_len == 0
        || end > frame.len()
        || frame.len() != padded_frame_len(end, E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
    {
        return Err(decryption_failed("invalid response frame bounds"));
    }
    let pad_nonzero = frame[end..].iter().fold(0u8, |acc, &b| acc | b);
    if pad_nonzero != 0 {
        return Err(decryption_failed("non-zero response padding"));
    }
    Ok(&frame[RESPONSE_FRAME_HEADER_LEN..end])
}
