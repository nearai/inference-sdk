use super::*;
use serde_json::Value;

struct DeploymentCheck(Arc<AtomicUsize>);
#[async_trait]
impl DeploymentVerifier for DeploymentCheck {
    async fn verify(&self, _: &MeasuredDeployment) -> Result<(), VerificationError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn direct_deployment_verifier_checks_every_report() {
    let (_server, _fixture, mut options) = setup(Fixture {
        direct: true,
        ..Default::default()
    })
    .await;
    assert!(DirectInferenceClient::with_options(Default::default()).is_err());
    let calls = Arc::new(AtomicUsize::new(0));
    options.model_verification.deployment = Some(Arc::new(DeploymentCheck(calls.clone())));
    let client = DirectInferenceClient::with_options(options.into()).unwrap();
    let verified = client.verify("vendor/model").await.unwrap();
    assert_eq!(verified.attestations.len(), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    client
        .verify_with_options(
            "vendor/model",
            VerifyOptions {
                force_refresh: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    client.create_chat_completion(body()).await.unwrap();
    let receipt = client.verify_response("chat-0").await.unwrap();
    assert_eq!(receipt.attestations.len(), 2);
    assert!(receipt.attestations.iter().all(|report| report
        .attestation
        .evidence
        .deployment_provenance
        == DeploymentProvenanceStatus::Verified));
}

#[tokio::test]
async fn direct_default_plaintext_chat_and_receipt() {
    let (_server, f, options) = setup(Fixture {
        direct: true,
        ..Default::default()
    })
    .await;
    let client = DirectInferenceClient::with_options(DirectInferenceClientOptions {
        api_key: options.api_key,
        base_url: options.base_url,
        headers: options.headers,
        model_verification: options.model_verification,
        ..Default::default()
    })
    .unwrap();
    let completion = client.create_chat_completion(body()).await.unwrap();
    let id = completion["id"].as_str().unwrap();
    assert_eq!(completion["choices"][0]["message"]["content"], "Hello");
    let receipt = client.verify_response(id).await.unwrap();
    assert_eq!(receipt.id, id);
    assert_eq!(
        receipt.signature_kind(),
        CompletionSignatureKind::ProviderTee
    );
    assert_eq!(receipt.attestations.len(), 2);
    assert_eq!(f.gateway.load(Ordering::SeqCst), 0);
    let receipts = f.receipts.lock().unwrap();
    let request: Value = serde_json::from_slice(&receipts[id].0).unwrap();
    assert_eq!(request["messages"][0]["content"], "Hello");
}

#[tokio::test]
async fn direct_client_verifies_entire_report_set_and_default_signature_kind() {
    let (_server, f, options) = setup(Fixture {
        direct: true,
        ..Default::default()
    })
    .await;
    let client = DirectInferenceClient::with_options(DirectInferenceClientOptions {
        api_key: options.api_key,
        base_url: options.base_url,
        headers: options.headers,
        model_verification: options.model_verification,
        ..Default::default()
    })
    .unwrap();
    let verified = client.verify("vendor/model").await.unwrap();
    assert_eq!(verified.attestations.len(), 2);
    assert_eq!(verified.tls_binding, GatewayTlsBinding::None);
    let chunks: Vec<_> = client
        .create_chat_completion_stream(body())
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert!(chunks.iter().any(|chunk| chunk["id"] == "chat-0"));
    let receipt = client.verify_response("chat-0").await.unwrap();
    assert_eq!(receipt.attestations.len(), 2);
    assert_eq!(f.gateway.load(Ordering::SeqCst), 0);
    let receipts = f.receipts.lock().unwrap();
    let request: Value = serde_json::from_slice(&receipts["chat-0"].0).unwrap();
    assert_eq!(request["messages"][0]["content"], "Hello");
}

#[tokio::test]
async fn direct_rejects_invalid_nonserving_report_before_chat() {
    let (_server, f, options) = setup(Fixture {
        direct: true,
        bad_model: true,
        ..Default::default()
    })
    .await;
    let client = DirectInferenceClient::with_options(options.into()).unwrap();
    assert_eq!(
        client
            .create_chat_completion(body())
            .await
            .unwrap_err()
            .code(),
        "policy.debug_enabled"
    );
    assert_eq!(f.chat.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn direct_ohttp_checks_the_serving_signer_and_verifies_receipts() {
    for case in ["valid", "alternate_spelling", "missing", "wrong_signer"] {
        let (_server, fixture, mut options) = setup(Fixture {
            direct: true,
            ohttp: (case != "missing").then(ohttp_config),
            wrong_ohttp_signer: case == "wrong_signer",
            alternate_direct_signer: case == "alternate_spelling",
            ..Default::default()
        })
        .await;
        options.ohttp = true;
        options.e2ee = true;
        let client = DirectInferenceClient::with_options(options.into()).unwrap();
        for streaming in [false, true] {
            let mut request = body();
            request["stream"] = json!(streaming);
            let response = client.send(client.chat_request(request).unwrap()).await;
            if matches!(case, "missing" | "wrong_signer") {
                assert!(response.is_err());
                assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
                continue;
            }
            let bytes = response.unwrap().bytes().await.unwrap();
            assert!(String::from_utf8(bytes).unwrap().contains("Hello"));
            let id = format!("chat-{}", usize::from(streaming));
            let receipt = client.verify_response(&id).await.unwrap();
            assert_eq!(receipt.attestations.len(), 2);
        }
    }
}
