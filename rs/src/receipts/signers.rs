use crate::{
    boundaries::signing_address::validate_input_signing_address, utils::errors::invalid_api_input,
    ApiError, CompletionSignature, CompletionSignatureKind, SigningIdentity,
    VerifiedModelAttestation,
};

/// Return every verified model report sharing a `provider_tee` signature's key.
pub fn find_model_attestations_for_signature<'a>(
    attestations: &'a [VerifiedModelAttestation],
    signature: &CompletionSignature,
) -> Result<Vec<&'a VerifiedModelAttestation>, ApiError> {
    matching_model_attestations(attestations, signature)
}

fn matching_model_attestations<'a>(
    attestations: &'a [VerifiedModelAttestation],
    signature: &CompletionSignature,
) -> Result<Vec<&'a VerifiedModelAttestation>, ApiError> {
    require_provider_signature(signature)?;
    let requested_signing_address = validate_input_signer(&signature.signer, "signature.signer")?;
    let mut matching = Vec::new();

    for (index, attestation) in attestations.iter().enumerate() {
        let attestation_signing_address = validate_input_signer(
            &attestation.evidence.signer,
            &format!("attestations[{index}].signer"),
        )?;
        if attestation.evidence.signer.signing_algo == signature.signer.signing_algo
            && attestation_signing_address == requested_signing_address
        {
            matching.push(attestation);
        }
    }

    if matching.is_empty() {
        return Err(ApiError::ModelAttestationSignerNotFound);
    }
    Ok(matching)
}

/// Return the first verified report matching the response signer.
/// Use [`find_model_attestations_for_signature`] for all matching reports.
#[deprecated(note = "use find_model_attestations_for_signature instead")]
pub fn find_model_attestation_for_signature<'a>(
    attestations: &'a [VerifiedModelAttestation],
    signature: &CompletionSignature,
) -> Result<&'a VerifiedModelAttestation, ApiError> {
    Ok(matching_model_attestations(attestations, signature)?[0])
}

fn require_provider_signature(signature: &CompletionSignature) -> Result<(), ApiError> {
    if signature.kind != CompletionSignatureKind::ProviderTee {
        return Err(invalid_api_input(
            "signature.kind",
            "unsupported_value",
            Some("provider_tee".to_owned()),
            Some(completion_signature_kind_name(signature.kind).to_owned()),
        ));
    }
    Ok(())
}

fn validate_input_signer(signer: &SigningIdentity, field: &str) -> Result<Vec<u8>, ApiError> {
    validate_input_signing_address(
        &signer.signing_address,
        Some(signer.signing_algo),
        &format!("{field}.signing_address"),
    )
}

fn completion_signature_kind_name(kind: CompletionSignatureKind) -> &'static str {
    match kind {
        CompletionSignatureKind::ProviderTee => "provider_tee",
        CompletionSignatureKind::Gateway => "gateway",
    }
}
