mod support;

use nearai_inference_sdk::{
    verify_gateway_response, verify_model_response, CompletionSignature, CompletionSignatureKind,
    SigningAlgo, SigningIdentity, VerificationError,
};
use serde::Deserialize;
use support::{verified_gateway_attestation, verified_model_attestation};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    request: String,
    response: String,
    signatures: Vec<Vector>,
    invalid_model_requests: Vec<InvalidModelRequest>,
    ecdsa_recovery_bytes: Vec<RecoveryByte>,
}
#[derive(Deserialize)]
struct InvalidModelRequest {
    request: String,
    reason: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryByte {
    value: u8,
    equivalent_to: Option<u8>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    kind: CompletionSignatureKind,
    signed_text: String,
    signature: String,
    signer: VectorSigner,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorSigner {
    signing_algo: SigningAlgo,
    signing_address: String,
}

#[test]
fn binds_both_signature_kinds_to_exact_bytes_and_the_attested_signer() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../test-fixtures/response-signatures.json")).unwrap();
    let (request, response) = (vectors.request.as_bytes(), vectors.response.as_bytes());
    for vector in vectors.signatures {
        let (kind, algo) = (vector.kind, vector.signer.signing_algo);
        let signature = CompletionSignature {
            kind,
            signed_text: vector.signed_text,
            signature: vector.signature,
            signer: SigningIdentity {
                signing_algo: algo,
                signing_address: vector.signer.signing_address,
            },
        };
        let signer = signature.signer.clone();
        let verify = |request: &[u8],
                      response: &[u8],
                      signature: &CompletionSignature,
                      signer: &SigningIdentity| {
            match kind {
                CompletionSignatureKind::ProviderTee => verify_model_response(
                    request,
                    response,
                    signature,
                    &verified_model_attestation(signer.clone()),
                ),
                CompletionSignatureKind::Gateway => verify_gateway_response(
                    request,
                    response,
                    signature,
                    &verified_gateway_attestation(signer.clone()),
                ),
            }
        };
        verify(request, response, &signature, &signer).unwrap();

        let mut normalized = signature.clone();
        normalized.signer.signing_address = format!(
            "0X{}",
            signer
                .signing_address
                .trim_start_matches("0x")
                .to_uppercase()
        );
        normalized.signature = format!("0X{}", signature.signature.to_uppercase());
        verify(request, response, &normalized, &signer).unwrap();

        let changed_request = [request, b" "].concat();
        let changed_response = [response, b" "].concat();
        for (changed_request, changed_response) in [
            (changed_request.as_slice(), response),
            (request, changed_response.as_slice()),
        ] {
            assert!(matches!(
                verify(changed_request, changed_response, &signature, &signer),
                Err(VerificationError::SignaturePayloadMismatch {
                    reason: "text_mismatch"
                })
            ));
        }

        let mut changed_text = signature.clone();
        changed_text.signed_text.push('x');
        assert!(matches!(
            verify(request, response, &changed_text, &signer),
            Err(VerificationError::SignaturePayloadMismatch { .. })
        ));
        let mut changed_signature = signature.clone();
        let mut bytes = hex::decode(&signature.signature).unwrap();
        bytes[0] ^= 1;
        changed_signature.signature = hex::encode(bytes);
        assert!(matches!(
            verify(request, response, &changed_signature, &signer),
            Err(VerificationError::SignatureInvalid { signing_algo }) if signing_algo == algo
        ));
        for malformed in ["gg".to_owned(), "00".to_owned()] {
            changed_signature.signature = malformed;
            assert!(matches!(
                verify(request, response, &changed_signature, &signer),
                Err(VerificationError::SignatureFormatInvalid {
                    field: "signature",
                    ..
                })
            ));
        }

        let mut different_signer = signer.clone();
        different_signer.signing_address =
            "11".repeat(signer.signing_address.trim_start_matches("0x").len() / 2);
        assert!(matches!(
            verify(request, response, &signature, &different_signer),
            Err(VerificationError::SignatureSignerMismatch)
        ));
        different_signer = signer.clone();
        different_signer.signing_algo = match algo {
            SigningAlgo::Ed25519 => SigningAlgo::Ecdsa,
            SigningAlgo::Ecdsa => SigningAlgo::Ed25519,
        };
        assert!(matches!(
            verify(request, response, &signature, &different_signer),
            Err(VerificationError::SignatureSignerMismatch)
        ));

        let mut wrong_kind = signature.clone();
        wrong_kind.kind = match kind {
            CompletionSignatureKind::ProviderTee => CompletionSignatureKind::Gateway,
            CompletionSignatureKind::Gateway => CompletionSignatureKind::ProviderTee,
        };
        assert!(matches!(
            verify(request, response, &wrong_kind, &signer),
            Err(VerificationError::SignatureKindMismatch { expected, actual })
                if expected == kind && actual == wrong_kind.kind
        ));

        if kind == CompletionSignatureKind::ProviderTee {
            for invalid in &vectors.invalid_model_requests {
                assert!(matches!(
                    verify(invalid.request.as_bytes(), response, &signature, &signer),
                    Err(VerificationError::SignaturePayloadMismatch { reason }) if reason == invalid.reason
                ));
            }
        }

        if algo == SigningAlgo::Ecdsa {
            let mut raw = hex::decode(&signature.signature).unwrap();
            let original = raw[64];
            for variant in &vectors.ecdsa_recovery_bytes {
                raw[64] = variant.value;
                changed_signature.signature = hex::encode(&raw);
                let result = verify(request, response, &changed_signature, &signer);
                if variant.equivalent_to == Some(original) {
                    result.unwrap();
                } else {
                    assert!(
                        matches!(result, Err(VerificationError::SignatureInvalid { .. })),
                        "recovery byte {}: {result:?}",
                        variant.value
                    );
                }
            }
        }
    }
}
