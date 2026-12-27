use super::{integrated::verify_receipt_with_retry, required_env};
use nearai_inference_sdk::{
    CompletionSignatureKind, InferenceClient, InferenceClientOptions, SigningAlgo,
};
use serde_json::json;
use std::error::Error;

pub(super) async fn verify_images(model: &str) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(required_env("NEARAI_API_KEY")?),
        base_url: required_env("NEARAI_BASE_URL")?,
        e2ee: true,
        ..Default::default()
    })?;
    let result = client
        .generate_image(json!({
            "model": model,
            "prompt": "A small sailboat on a calm lake",
        }))
        .await?;
    let data = result["data"].as_array().ok_or("missing images")?;
    assert_eq!(data.len(), 1);
    let id = result["id"].as_str().ok_or("missing receipt ID")?;
    assert!(!id.is_empty());
    let receipt = verify_receipt_with_retry(&client, id).await?;
    assert_eq!(receipt.id, id);
    assert_eq!(
        receipt.signature_kind(),
        CompletionSignatureKind::ProviderTee
    );
    assert_eq!(receipt.signature.signer.signing_algo, SigningAlgo::Ed25519);
    Ok(())
}
