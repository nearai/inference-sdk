use crate::{utils::decode_hex, utils::errors::invalid_api_input, ApiError, SigningAlgo};

pub(crate) fn validate_input_signing_address(
    signing_address: &str,
    signing_algo: Option<SigningAlgo>,
    field: &str,
) -> Result<Vec<u8>, ApiError> {
    let signing_address = decode_hex(signing_address)
        .map_err(|_| invalid_api_input(field, "invalid_hex", None, None))?;

    let (is_valid_length, expected) = match signing_algo {
        Some(algo) => (
            signing_address.len() == algo.address_len(),
            format!("{}-byte hexadecimal signing address", algo.address_len()),
        ),
        None => (
            matches!(signing_address.len(), 20 | 32 | 64),
            "a 20-, 32- or 64-byte hexadecimal signing address".into(),
        ),
    };
    if is_valid_length {
        return Ok(signing_address);
    }
    Err(invalid_api_input(
        field,
        "wrong_length",
        Some(expected),
        Some(format!("{} bytes", signing_address.len())),
    ))
}
