// Authenticate evidence manually, retain ciphertext and verify receipts.
use example_rs::utils::*;
use futures_util::StreamExt;
use nearai_inference_sdk::*;
use std::sync::{Arc, Mutex};

#[tokio::main]
async fn main() -> Result<()> {
    let key = api_key()?;
    let model = golden_model();
    let signing_algo = algo()?;
    let mut cloud = CloudApiOptions {
        base_url: gateway(),
        ..Default::default()
    };
    let fetched = fetch_gateway_attestation(
        &cloud,
        GatewayAttestationFetchOptions {
            signing_algo: Some(signing_algo),
            ..Default::default()
        },
    )
    .await?;
    let verified_gateway = verify_gateway_attestation(
        &fetched.attestation,
        &fetched.client_binding,
        GatewayAttestationOptions::default(),
        GatewayAttestationVerifiers::default(),
    )
    .await?;
    println!("Gateway attestation verified.");
    let pin = match &verified_gateway.tls_binding {
        GatewayTlsBinding::Attested { spki_fingerprint } => spki_fingerprint,
        _ => return Err("Gateway did not supply attested TLS binding".into()),
    };
    let http = create_pinned_tls_client(std::slice::from_ref(pin))?;
    cloud.http_client = Some(http.clone());
    cloud.api_key = Some(key.clone());
    let fetched_model_attestations = fetch_model_attestations(
        &cloud,
        ModelAttestationFetchOptions {
            signing_algo: Some(signing_algo),
            ..ModelAttestationFetchOptions::new(&model)
        },
    )
    .await?;
    if fetched_model_attestations.attestations.is_empty() {
        return Err("Gateway returned no model attestations".into());
    }
    let mut model_attestations = Vec::new();
    for report in &fetched_model_attestations.attestations {
        model_attestations.push(
            verify_model_attestation(
                report,
                &fetched_model_attestations.client_binding,
                ModelAttestationOptions::default(),
                ModelAttestationVerifiers::default(),
            )
            .await?,
        );
    }
    println!("Verified {} model attestations.", model_attestations.len());
    verify_golden_measurements(&verified_gateway, &model_attestations, None).await?;
    println!("Golden measurements verified.");
    let selected_model_attestation = model_attestations
        .iter()
        .find(|attestation| {
            attestation.evidence.signer.signing_algo == signing_algo
                && attestation.signing_public_key.is_some()
        })
        .ok_or("No verified model public key")?;
    let model_key = E2eeModelKey {
        signing_algo,
        public_key: selected_model_attestation
            .signing_public_key
            .clone()
            .unwrap(),
    };
    for stream in [false, true] {
        let prepared =
            prepare_e2ee_chat_request(request(&cloud.base_url, &key, &model, stream)?, &model_key)?;
        let wire_request = prepared
            .request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .ok_or("Missing request body")?
            .to_vec();
        let response = http
            .execute(
                prepared
                    .request
                    .try_clone()
                    .ok_or("Request cannot be cloned")?,
            )
            .await?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!("Chat request returned HTTP {}", response.status()).into());
        }
        // Capture ciphertext through EOF before checking the signed request and response.
        let (wire_response, plaintext) = if stream {
            let captured = Arc::new(Mutex::new(Vec::new()));
            let recording = captured.clone();
            let source: ByteStream = Box::pin(response.bytes_stream().map(move |chunk| {
                let chunk = chunk.map_err(|_| {
                    InferenceError::from(ApiError::Transport {
                        resource: ApiResource::Completion,
                        reason: ApiTransportReason::ResponseBody,
                    })
                })?;
                recording
                    .lock()
                    .expect("recording lock")
                    .extend_from_slice(&chunk);
                Ok(chunk)
            }));
            let output = read_stream(prepared.decrypt_sse(source)).await?;
            let wire = captured.lock().expect("recording lock").clone();
            (wire, output)
        } else {
            let wire = response.bytes().await?.to_vec();
            let plaintext = serde_json::to_vec(&prepared.decrypt_json(&wire)?)?;
            (wire, plaintext)
        };
        let id = completion_id(&plaintext, stream)?;
        let signature = fetch_completion_signature(
            &cloud,
            CompletionSignatureQuery {
                completion_id: &id,
                signing_algo: Some(signing_algo),
            },
        )
        .await?;
        match signature.kind {
            CompletionSignatureKind::ProviderTee => {
                verify_model_response(
                    &wire_request,
                    &wire_response,
                    &signature,
                    selected_model_attestation,
                )?;
                let matching_attestations =
                    find_model_attestations_for_signature(&model_attestations, &signature)?;
                println!(
                    "Verified model response signature ({} matching reports).",
                    matching_attestations.len()
                );
            }
            CompletionSignatureKind::Gateway => {
                verify_gateway_response(
                    &wire_request,
                    &wire_response,
                    &signature,
                    &verified_gateway,
                )?;
                println!("Verified Gateway response signature.");
            }
        }
        display(&plaintext, stream)?;
    }
    Ok(())
}
