mod support;

use nearai_inference_sdk::{
    verify_gateway_response, verify_model_response, CompletionSignature, CompletionSignatureKind,
    SigningAlgo, SigningIdentity, VerificationError,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use support::{verified_gateway_attestation, verified_model_attestation};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    request: String,
    response: String,
    signatures: Vec<Vector>,
    invalid_model_requests: Vec<InvalidModelRequest>,
    ecdsa_recovery_bytes: Vec<RecoveryByte>,
    signer_cases: Vec<SignerCase>,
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

#[derive(Deserialize)]
struct SignerCase {
    name: String,
    target: String,
    ed25519: VectorSigner,
    ecdsa: VectorSigner,
    code: String,
}

impl From<&VectorSigner> for SigningIdentity {
    fn from(value: &VectorSigner) -> Self {
        Self {
            signing_algo: value.signing_algo,
            signing_address: value.signing_address.clone(),
        }
    }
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
            signer: (&vector.signer).into(),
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

        for case in &vectors.signer_cases {
            let replacement = match algo {
                SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
                SigningAlgo::Ed25519 => &case.ed25519,
                SigningAlgo::Ecdsa => &case.ecdsa,
            };
            let mut receipt = signature.clone();
            let mut attested = signer.clone();
            match case.target.as_str() {
                "receipt" => receipt.signer = replacement.into(),
                "attestation" => attested = replacement.into(),
                other => panic!("unexpected signer target: {other}"),
            }
            let error = verify(request, response, &receipt, &attested).unwrap_err();
            assert_eq!(error.code(), case.code, "{}", case.name);
        }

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

#[test]
fn encrypted_receipts_require_the_original_request_context() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../test-fixtures/pq-interop.json")).unwrap();

    for case in cases {
        let signer = SigningIdentity {
            signing_algo: serde_json::from_value(case["algorithm"].clone()).unwrap(),
            signing_address: case["receipt"]["signing_address"].as_str().unwrap().into(),
        };
        let mut attestation = verified_model_attestation(signer.clone());
        attestation.model_key_id = Some(case["pin"].as_str().unwrap().into());
        attestation.signing_public_key = Some(case["signing_key"].as_str().unwrap().into());
        std::sync::Arc::make_mut(&mut attestation.report).model_name =
            Some(case["model"].as_str().unwrap().into());

        let signature = CompletionSignature {
            kind: CompletionSignatureKind::ProviderTee,
            signer,
            signed_text: case["receipt"]["text"].as_str().unwrap().into(),
            signature: case["receipt"]["signature"].as_str().unwrap().into(),
        };
        let request = case["request"].as_str().unwrap().as_bytes();
        let response = case["response"].as_str().unwrap().as_bytes();
        let path = case["path"].as_str().unwrap();
        let frame = hex::decode(case["request_frame"].as_str().unwrap()).unwrap();
        let nonce: &[u8; 16] = frame[9..25].try_into().unwrap();

        verify_model_response(request, response, (&signature, path, nonce), &attestation).unwrap();

        assert!(verify_model_response(request, response, &signature, &attestation).is_err());
        for context in [
            (&signature, path, &[0; 16]),
            (&signature, "/v1/embeddings", nonce),
        ] {
            assert!(verify_model_response(request, response, context, &attestation).is_err());
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PqVectors {
    model: String,
    path: String,
    response_id: String,
    request_nonce: String,
    request: String,
    response: String,
    edits: Vec<Edit>,
    cases: Vec<PqCase>,
}

#[derive(Deserialize)]
struct Edit {
    name: String,
    head: String,
    drop: usize,
    tail: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PqCase {
    algorithm: SigningAlgo,
    public_key: String,
    address: String,
    model_key_id: String,
    receipts: Vec<PqReceipt>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PqReceipt {
    kind: CompletionSignatureKind,
    signed_text: String,
    signature: String,
    rejected: BTreeMap<String, String>,
}

#[test]
fn pq_receipts_accept_only_their_own_signature() {
    let vectors: PqVectors =
        serde_json::from_str(include_str!("../../test-fixtures/pq-receipts.json")).unwrap();
    let (request, response) = (vectors.request.as_bytes(), vectors.response.as_bytes());
    let nonce: [u8; 16] = hex::decode(&vectors.request_nonce)
        .unwrap()
        .try_into()
        .unwrap();

    for case in &vectors.cases {
        let signer = SigningIdentity {
            signing_algo: case.algorithm,
            signing_address: case.address.clone(),
        };
        let mut gateway = verified_gateway_attestation(signer.clone());
        std::sync::Arc::make_mut(&mut gateway.report).signing_public_key =
            Some(case.public_key.clone());
        let mut model = verified_model_attestation(signer.clone());
        model.model_key_id = Some(case.model_key_id.clone());
        model.signing_public_key = Some(case.public_key.clone());
        std::sync::Arc::make_mut(&mut model.report).model_name = Some(vectors.model.clone());

        for receipt in &case.receipts {
            let verify = |signature: &str| {
                let signature = CompletionSignature {
                    kind: receipt.kind,
                    signer: signer.clone(),
                    signed_text: receipt.signed_text.clone(),
                    signature: signature.to_owned(),
                };
                match receipt.kind {
                    CompletionSignatureKind::Gateway => verify_gateway_response(
                        request,
                        response,
                        (&signature, vectors.response_id.as_str()),
                        &gateway,
                    ),
                    CompletionSignatureKind::ProviderTee => verify_model_response(
                        request,
                        response,
                        (&signature, vectors.path.as_str(), &nonce),
                        &model,
                    ),
                }
            };
            let valid = &receipt.signature;
            verify(valid).unwrap();

            let mut rejected = receipt.rejected.clone();
            for edit in &vectors.edits {
                let kept = &valid[edit.head.len()..valid.len() - edit.drop];
                rejected.insert(
                    edit.name.clone(),
                    format!("{}{kept}{}", edit.head, edit.tail),
                );
            }
            for other in &vectors.cases {
                for item in &other.receipts {
                    if &item.signature != valid {
                        rejected.insert(
                            format!("{} {:?} signature", other.algorithm, item.kind),
                            item.signature.clone(),
                        );
                    }
                }
            }
            for (name, signature) in &rejected {
                let error = verify(signature).unwrap_err();
                assert_eq!(error.code(), "signature.invalid", "{name}");
            }
        }
    }
}
