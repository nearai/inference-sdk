pub(crate) mod errors;

use crate::VerificationError;
use rand::RngCore;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256, Sha384};

pub const NONCE_BYTES: usize = 32;

/// Used with `serde(default)` when a field may be absent but null is invalid.
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

pub fn generate_nonce() -> String {
    let mut bytes = [0u8; NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    let normalized = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    hex::decode(normalized).map_err(|_| ())
}

pub(crate) fn input_hex(value: &str, field: &str) -> Result<Vec<u8>, VerificationError> {
    decode_hex(value)
        .ok()
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| VerificationError::InvalidInput {
            field: field.into(),
            reason: "invalid_hex".into(),
        })
}

pub(crate) fn require_input_bytes(
    value: &str,
    length: usize,
    field: &str,
) -> Result<Vec<u8>, VerificationError> {
    let bytes = input_hex(value, field)?;
    if bytes.len() != length {
        return Err(VerificationError::InvalidInput {
            field: field.into(),
            reason: "wrong_length".into(),
        });
    }
    Ok(bytes)
}

pub fn require_hex_length(value: &str, length: usize) -> Result<Vec<u8>, ()> {
    let bytes = decode_hex(value)?;
    if bytes.len() != length {
        return Err(());
    }
    Ok(bytes)
}

pub(crate) fn validate_verifier_url(
    url: &str,
    field: &str,
    allow_query: bool,
) -> Result<(), VerificationError> {
    // URL parsing normalizes whitespace, backslashes and missing authorities.
    // Reject them before a vendor request can be routed to an unintended host.
    let valid = !url.contains(['#', '\\'])
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
        && (allow_query || !url.contains('?'))
        && url.split_once("://").is_some_and(|(_, rest)| {
            let authority = rest.split(['/', '?']).next().unwrap_or_default();
            !authority.is_empty() && !authority.contains('@')
        })
        && url::Url::parse(url)
            .is_ok_and(|parsed| matches!(parsed.scheme(), "http" | "https") && parsed.has_host());
    if !valid {
        return Err(VerificationError::InvalidInput {
            field: field.into(),
            reason: "invalid_url".into(),
        });
    }
    Ok(())
}

pub fn sha256(value: impl AsRef<[u8]>) -> Vec<u8> {
    Sha256::digest(value.as_ref()).to_vec()
}

pub fn sha384(value: impl AsRef<[u8]>) -> Vec<u8> {
    Sha384::digest(value.as_ref()).to_vec()
}
