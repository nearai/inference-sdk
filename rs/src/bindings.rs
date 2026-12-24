use crate::errors::VerificationError;
use crate::types::{SigningAlgo, SigningIdentity};
use crate::util::{require_hex_length, sha256};

pub fn verify_reported_nonce(
    reported_nonce: &str,
    nonce: &str,
    source: &'static str,
) -> Result<(), VerificationError> {
    let expected = require_hex_length(nonce, 32).map_err(|_| VerificationError::InvalidInput {
        field: "nonce".to_owned(),
        reason: "expected a 32-byte hexadecimal nonce".to_owned(),
    })?;
    let reported =
        require_hex_length(reported_nonce, 32).map_err(|_| VerificationError::InvalidInput {
            field: match source {
                "nvidia_payload" => "nvidia_payload.nonce".to_owned(),
                _ => "attestation.nonce".to_owned(),
            },
            reason: "expected a 32-byte hexadecimal nonce".to_owned(),
        })?;
    if expected != reported {
        return Err(VerificationError::NonceMismatch { binding: source });
    }
    Ok(())
}

pub fn validate_signing_identity(
    signer: &SigningIdentity,
) -> Result<SigningIdentity, VerificationError> {
    let expected_length = match signer.signing_algo {
        SigningAlgo::Ecdsa => 20,
        SigningAlgo::Ed25519 => 32,
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => 64,
    };
    require_hex_length(&signer.signing_address, expected_length).map_err(|_| {
        VerificationError::InvalidInput {
            field: "attestation.signer.signing_address".to_owned(),
            reason: format!("expected a {expected_length}-byte hexadecimal signing address"),
        }
    })?;
    Ok(signer.clone())
}

pub fn verify_report_data_claim(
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
pub fn verify_report_data_binding(
    report_data: &[u8],
    nonce: &str,
    signing_address: &str,
) -> Result<(), VerificationError> {
    verify_quote_report_data_nonce(report_data, nonce)?;
    let signing_address = decode_signing_address(signing_address)?;
    let mut expected = vec![0u8; 32];
    expected[..signing_address.len()].copy_from_slice(&signing_address);
    if report_data[..32] != expected {
        return Err(VerificationError::ReportDataMismatch {
            binding: "signer_binding",
        });
    }
    Ok(())
}

#[cfg(test)]
fn verify_ephemeral_model_binding(
    report_data: &[u8],
    nonce: &str,
    public_key: &str,
    model: &str,
    signing_algo: crate::SigningAlgo,
) -> Result<(), VerificationError> {
    verify_ephemeral_model_binding_with_tls(
        report_data,
        nonce,
        public_key,
        model,
        signing_algo,
        None,
    )
}

pub(crate) fn verify_ephemeral_model_binding_with_tls(
    report_data: &[u8],
    nonce: &str,
    public_key: &str,
    model: &str,
    signing_algo: crate::SigningAlgo,
    tls_fingerprint: Option<&str>,
) -> Result<(), VerificationError> {
    verify_quote_report_data_nonce(report_data, nonce)?;
    let (key_len, domain) = match signing_algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => {
            return Err(VerificationError::ReportDataInvalid {
                reason: "ephemeral_signer",
            })
        }
        crate::SigningAlgo::Ed25519 => (32, b"nearai-ephemeral-ed25519-model-key-v1\0".as_slice()),
        crate::SigningAlgo::Ecdsa => (64, b"nearai-ephemeral-ecdsa-model-key-v1\0".as_slice()),
    };
    let key = require_hex_length(public_key, key_len).map_err(|_| {
        VerificationError::ReportDataInvalid {
            reason: "ephemeral_signer",
        }
    })?;
    let model_len =
        u32::try_from(model.len()).map_err(|_| VerificationError::ReportDataInvalid {
            reason: "model_length",
        })?;
    let mut binding = domain.to_vec();
    binding.extend_from_slice(&key);
    binding.extend_from_slice(&model_len.to_be_bytes());
    binding.extend_from_slice(model.as_bytes());
    if let Some(fingerprint) = tls_fingerprint {
        let fingerprint = require_hex_length(fingerprint, 32).map_err(|_| {
            VerificationError::ReportDataInvalid {
                reason: "tls_fingerprint",
            }
        })?;
        binding.push(1);
        binding.extend_from_slice(&fingerprint);
    } else {
        binding.push(0);
    }

    if report_data[..32] != sha256(binding) {
        return Err(VerificationError::ReportDataMismatch {
            binding: "ephemeral_model",
        });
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
pub fn verify_report_data_binding_with_tls_fingerprint(
    report_data: &[u8],
    nonce: &str,
    signing_address: &str,
    reported_spki_fingerprint: &str,
    peer_spki_fingerprint: &str,
) -> Result<String, VerificationError> {
    verify_quote_report_data_nonce(report_data, nonce)?;
    let reported = require_hex_length(reported_spki_fingerprint, 32).map_err(|_| {
        VerificationError::InvalidInput {
            field: "attestation.spki_fingerprint".to_owned(),
            reason: "expected a 32-byte hexadecimal SPKI fingerprint".to_owned(),
        }
    })?;
    let signing_address = decode_signing_address(signing_address)?;
    let mut binding_data = signing_address;
    binding_data.extend_from_slice(&reported);
    if report_data[..32] != sha256(binding_data) {
        return Err(VerificationError::ReportDataMismatch {
            binding: "signer_tls_binding",
        });
    }

    let peer = require_hex_length(peer_spki_fingerprint, 32).map_err(|_| {
        VerificationError::InvalidInput {
            field: "client_binding.spki_fingerprint".to_owned(),
            reason: "expected a 32-byte hexadecimal SPKI fingerprint".to_owned(),
        }
    })?;
    if reported != peer {
        return Err(VerificationError::SpkiFingerprintMismatch);
    }
    Ok(hex::encode(reported))
}

pub fn verify_app_compose_binding(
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

pub(crate) fn verify_quote_report_data_nonce(
    report_data: &[u8],
    nonce: &str,
) -> Result<(), VerificationError> {
    if report_data.len() != 64 {
        return Err(VerificationError::ReportDataInvalid {
            reason: "quote_report_data",
        });
    }
    let expected_nonce =
        require_hex_length(nonce, 32).map_err(|_| VerificationError::InvalidInput {
            field: "nonce".to_owned(),
            reason: "expected a 32-byte hexadecimal nonce".to_owned(),
        })?;
    if report_data[32..64] != expected_nonce {
        return Err(VerificationError::NonceMismatch {
            binding: "quote_report_data",
        });
    }
    Ok(())
}

fn decode_signing_address(value: &str) -> Result<Vec<u8>, VerificationError> {
    crate::util::decode_hex(value).map_err(|_| VerificationError::InvalidInput {
        field: "attestation.signer.signing_address".to_owned(),
        reason: "expected hexadecimal signing address".to_owned(),
    })
}

#[cfg(test)]
mod ephemeral_model_tests {
    use super::*;

    #[test]
    fn shared_ephemeral_vectors_cover_algorithms_models_and_tls() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../test-fixtures/ephemeral-model-key.json"))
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

            verify_ephemeral_model_binding_with_tls(&report, nonce, key, model, algo, tls).unwrap();
            assert!(verify_ephemeral_model_binding_with_tls(
                &report, nonce, key, "other", algo, tls
            )
            .is_err());
            if tls.is_some() {
                assert!(verify_ephemeral_model_binding(&report, nonce, key, model, algo).is_err());
            }
        }
    }

    #[test]
    fn ephemeral_evidence_binds_model_signer_and_nonce() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../test-fixtures/ephemeral-model-key.json"))
                .unwrap();
        let nonce = fixture["nonce"].as_str().unwrap();
        let signer = fixture["signer"].as_str().unwrap();
        let model = fixture["model"].as_str().unwrap();
        let report = hex::decode(fixture["report_data"].as_str().unwrap()).unwrap();
        let default_mode = hex::decode(format!("{signer}{nonce}")).unwrap();

        verify_ephemeral_model_binding(&report, nonce, signer, model, crate::SigningAlgo::Ed25519)
            .unwrap();
        for (report, nonce, signer, model) in [
            (report.as_slice(), nonce, signer, "different-model"),
            (report.as_slice(), nonce, &"11".repeat(32), model),
            (report.as_slice(), &"11".repeat(32), signer, model),
            (default_mode.as_slice(), nonce, signer, model),
        ] {
            assert!(verify_ephemeral_model_binding(
                report,
                nonce,
                signer,
                model,
                crate::SigningAlgo::Ed25519
            )
            .is_err());
        }

        let ecdsa = crate::SigningAlgo::Ecdsa;
        let ecdsa_key = fixture["ecdsa_public_key"].as_str().unwrap();
        let ecdsa_report = hex::decode(fixture["ecdsa_report_data"].as_str().unwrap()).unwrap();
        verify_ephemeral_model_binding(&ecdsa_report, nonce, ecdsa_key, model, ecdsa).unwrap();
        assert!(verify_ephemeral_model_binding(
            &ecdsa_report,
            nonce,
            &"11".repeat(64),
            model,
            ecdsa
        )
        .is_err());
        assert!(verify_ephemeral_model_binding(
            &ecdsa_report,
            nonce,
            signer,
            model,
            crate::SigningAlgo::Ed25519
        )
        .is_err());
    }
}
