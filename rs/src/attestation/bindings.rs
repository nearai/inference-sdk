use crate::utils::{input_hex, require_hex_length, require_input_bytes, sha256};
use crate::VerificationError;
use crate::{SigningAlgo, SigningIdentity};

pub(super) fn verify_reported_nonce(
    reported_nonce: &str,
    nonce: &str,
    source: &'static str,
) -> Result<(), VerificationError> {
    let expected = require_input_bytes(nonce, 32, "nonce")?;
    let field = match source {
        "compose_manager_attestation" => "compose_manager_attestation.nonce",
        _ => "attestation.nonce",
    };
    let reported = require_input_bytes(reported_nonce, 32, field)?;
    if expected != reported {
        return Err(VerificationError::NonceMismatch { binding: source });
    }
    Ok(())
}

pub(super) fn validate_signing_identity(
    signer: &SigningIdentity,
) -> Result<SigningIdentity, VerificationError> {
    let expected_length = signer.signing_algo.address_len();
    require_input_bytes(
        &signer.signing_address,
        expected_length,
        "attestation.signer.signing_address",
    )?;
    Ok(signer.clone())
}

pub(super) fn verify_report_data_claim(
    claimed_report_data: Option<&str>,
    authenticated_report_data: &[u8],
) -> Result<(), VerificationError> {
    let Some(claimed_report_data) = claimed_report_data else {
        return Ok(());
    };
    let reported = require_hex_length(claimed_report_data, 64).map_err(|_| {
        VerificationError::ReportDataInvalid {
            reason: "reported_quote_data",
        }
    })?;
    if reported != authenticated_report_data {
        return Err(VerificationError::ReportDataMismatch {
            binding: "reported_quote_data",
        });
    }
    Ok(())
}

/// Verify the signer-and-nonce report-data layout used when TLS binding is not
/// requested. The first half is the signing address zero-padded to 32 bytes;
/// the second half is the caller nonce.
pub(super) fn verify_report_data_binding(
    report_data: &[u8],
    nonce: &str,
    signing_address: &str,
) -> Result<(), VerificationError> {
    verify_quote_report_data_nonce(report_data, nonce)?;
    let signing_address = input_hex(signing_address, "attestation.signer.signing_address")?;
    if signing_address.len() > 32 {
        return Err(model_key_mismatch());
    }
    let mut expected = vec![0u8; 32];
    expected[..signing_address.len()].copy_from_slice(&signing_address);
    if report_data[..32] != expected {
        return Err(VerificationError::ReportDataMismatch {
            binding: "signer_binding",
        });
    }
    Ok(())
}

pub(super) fn model_key_mismatch() -> VerificationError {
    crate::utils::errors::protocol(
        "binding.model_public_key_mismatch",
        "model key does not match the attested signer",
    )
}

pub(super) fn verify_ephemeral_model_binding(
    report_data: &[u8],
    nonce: &str,
    public_key: &str,
    model: &str,
    signing_algo: SigningAlgo,
) -> Result<(), VerificationError> {
    verify_quote_report_data_nonce(report_data, nonce)?;
    let (key_len, domain) = match signing_algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(model_key_mismatch()),
        crate::SigningAlgo::Ed25519 => (32, b"nearai-ephemeral-ed25519-model-key-v1\0".as_slice()),
        crate::SigningAlgo::Ecdsa => (64, b"nearai-ephemeral-ecdsa-model-key-v1\0".as_slice()),
    };
    let key = input_hex(public_key, "attestation.signing_public_key")?;
    if key.len() != key_len {
        return Err(model_key_mismatch());
    }
    let model_len =
        u32::try_from(model.len()).map_err(|_| VerificationError::ReportDataInvalid {
            reason: "model_length",
        })?;
    let mut binding = domain.to_vec();
    binding.extend_from_slice(&key);
    binding.extend_from_slice(&model_len.to_be_bytes());
    binding.extend_from_slice(model.as_bytes());
    binding.push(0); // Gateway transport does not bind model TLS.
    if report_data[..32] != sha256(binding) {
        return Err(model_key_mismatch());
    }

    Ok(())
}

/// Verify the signer-and-TLS report-data layout held inside an Intel-signed
/// quote:
///
/// - bytes [0, 32): SHA-256(signing-address bytes || TLS SPKI fingerprint)
/// - bytes [32, 64): caller's 32-byte nonce
///
/// The returned normalized fingerprint is valid only after it matches the TLS
/// peer observed by the client.
pub(super) fn verify_report_data_binding_with_tls_fingerprint(
    report_data: &[u8],
    nonce: &str,
    signing_address: &str,
    reported_spki_fingerprint: &str,
    peer_spki_fingerprint: &str,
) -> Result<String, VerificationError> {
    verify_quote_report_data_nonce(report_data, nonce)?;
    let reported = require_input_bytes(
        reported_spki_fingerprint,
        32,
        "attestation.spki_fingerprint",
    )?;
    let signing_address = input_hex(signing_address, "attestation.signer.signing_address")?;
    let mut binding_data = signing_address;
    binding_data.extend_from_slice(&reported);
    if report_data[..32] != sha256(binding_data) {
        return Err(VerificationError::ReportDataMismatch {
            binding: "signer_tls_binding",
        });
    }

    let peer = require_input_bytes(peer_spki_fingerprint, 32, "client_binding.spki_fingerprint")?;
    if reported != peer {
        return Err(VerificationError::SpkiFingerprintMismatch);
    }
    Ok(hex::encode(reported))
}

pub(super) fn verify_app_compose_binding(
    app_compose: &str,
    mr_config_id: &[u8],
    compose_hash: Option<&str>,
) -> Result<(), VerificationError> {
    if mr_config_id.len() < 33 {
        return Err(VerificationError::MrConfigIdInvalid {
            reason: "wrong_length",
        });
    }
    if mr_config_id[0] != 0x01 {
        return Err(VerificationError::MrConfigIdInvalid {
            reason: "unsupported_version",
        });
    }
    let expected = sha256(app_compose.as_bytes());
    if mr_config_id[1..33] != expected
        || compose_hash
            .is_some_and(|hash| require_hex_length(hash, 32).as_deref() != Ok(expected.as_slice()))
    {
        return Err(VerificationError::AppComposeMrConfigIdMismatch);
    }
    Ok(())
}

pub(super) fn verify_quote_report_data_nonce(
    report_data: &[u8],
    nonce: &str,
) -> Result<(), VerificationError> {
    if report_data.len() != 64 {
        return Err(VerificationError::ReportDataInvalid {
            reason: "quote_report_data",
        });
    }
    let expected_nonce = require_input_bytes(nonce, 32, "nonce")?;
    if report_data[32..64] != expected_nonce {
        return Err(VerificationError::NonceMismatch {
            binding: "quote_report_data",
        });
    }
    Ok(())
}

#[cfg(test)]
mod ephemeral_model_tests {
    use super::*;

    #[test]
    fn shared_ephemeral_vectors_cover_algorithms_models_and_tls() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-fixtures/ephemeral-model-key.json"
        ))
        .unwrap();
        let nonce = fixture["nonce"].as_str().unwrap();
        for vector in fixture["vectors"].as_array().unwrap() {
            let algo = if vector["algorithm"] == "ecdsa" {
                crate::SigningAlgo::Ecdsa
            } else {
                crate::SigningAlgo::Ed25519
            };
            let report = hex::decode(vector["report_data"].as_str().unwrap()).unwrap();
            let key = vector["public_key"].as_str().unwrap();
            let model = vector["model"].as_str().unwrap();
            let tls = vector["tls_fingerprint"].as_str();

            let verified = verify_ephemeral_model_binding(&report, nonce, key, model, algo);
            if tls.is_some() {
                assert_eq!(
                    verified.unwrap_err().code(),
                    "binding.model_public_key_mismatch"
                );
            } else {
                verified.unwrap();
                assert_eq!(
                    verify_ephemeral_model_binding(&report, nonce, key, "other", algo)
                        .unwrap_err()
                        .code(),
                    "binding.model_public_key_mismatch"
                );
            }
        }
    }

    #[test]
    fn ephemeral_evidence_binds_signer_algorithm_and_nonce() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-fixtures/ephemeral-model-key.json"
        ))
        .unwrap();
        let nonce = fixture["nonce"].as_str().unwrap();
        let signer = fixture["signer"].as_str().unwrap();
        let model = fixture["model"].as_str().unwrap();
        let report = hex::decode(fixture["report_data"].as_str().unwrap()).unwrap();
        let default_mode = hex::decode(format!("{signer}{nonce}")).unwrap();
        let ecdsa_report = hex::decode(fixture["ecdsa_report_data"].as_str().unwrap()).unwrap();
        let ed = SigningAlgo::Ed25519;
        for (data, key, algo) in [
            (&report, "11".repeat(32), ed),
            (&default_mode, signer.to_owned(), ed),
            (&ecdsa_report, "11".repeat(64), SigningAlgo::Ecdsa),
            (&ecdsa_report, signer.to_owned(), ed),
        ] {
            assert_eq!(
                verify_ephemeral_model_binding(data, nonce, &key, model, algo)
                    .unwrap_err()
                    .code(),
                "binding.model_public_key_mismatch"
            );
        }
        assert!(matches!(
            verify_ephemeral_model_binding(&report, &"11".repeat(32), signer, model, ed),
            Err(VerificationError::NonceMismatch {
                binding: "quote_report_data"
            })
        ));
    }
}
