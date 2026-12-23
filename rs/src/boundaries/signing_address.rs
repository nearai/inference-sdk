use crate::{utils::decode_hex, utils::errors::invalid_api_input, ApiError, SigningAlgo};

pub(crate) fn validate_input_signing_address(
    signing_address: &str,
    signing_algo: Option<SigningAlgo>,
    field: &str,
) -> Result<Vec<u8>, ApiError> {
    let signing_address = decode_hex(signing_address)
        .map_err(|_| invalid_api_input(field, "invalid_hex", None, None))?;

    let (is_valid_length, expected) = match signing_algo {
        Some(SigningAlgo::Ecdsa) => (
            signing_address.len() == 20,
            "20-byte hexadecimal signing address",
        ),
        Some(SigningAlgo::Ed25519) => (
            signing_address.len() == 32,
            "32-byte hexadecimal signing address",
        ),
        None => (
            matches!(signing_address.len(), 20 | 32),
            "a 20- or 32-byte hexadecimal signing address",
        ),
    };
    if is_valid_length {
        return Ok(signing_address);
    }
    Err(invalid_api_input(
        field,
        "wrong_length",
        Some(expected.to_owned()),
        Some(format!("{} bytes", signing_address.len())),
    ))
}
