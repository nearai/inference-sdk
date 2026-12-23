//! X.509 certificate decoding shared by Intel PCS and AMD KDS.

pub(crate) fn cert_der(input: &[u8]) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context;
    use base64::{engine::general_purpose::STANDARD, Engine};
    if input.starts_with(b"-----BEGIN CERTIFICATE-----") {
        let pem = std::str::from_utf8(input)?.trim();
        let body = pem
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|s| {
                s.split_once("-----END CERTIFICATE-----")
                    .map(|(cert, _)| cert)
            })
            .context("invalid PEM certificate")?;
        Ok(STANDARD.decode(body.split_ascii_whitespace().collect::<String>())?)
    } else {
        Ok(input.to_vec())
    }
}
