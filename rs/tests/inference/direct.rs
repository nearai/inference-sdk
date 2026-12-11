use super::*;
use serde_json::Value;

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
