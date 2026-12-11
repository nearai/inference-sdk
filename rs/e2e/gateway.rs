mod integrated;
mod messages;
mod responses;
mod systemone;

use nearai_inference_sdk::SigningIdentity;
use serde::Deserialize;
use serde_json::Value;
use std::{env, error::Error, io};

#[derive(Deserialize)]
struct ReceiptMode {
    id: String,
    signing_algo: nearai_inference_sdk::SigningAlgo,
    ohttp: bool,
}
#[derive(Deserialize)]
struct ChatMode {
    #[serde(flatten)]
    receipt: ReceiptMode,
    e2ee: bool,
    version: u8,
}
#[derive(Deserialize)]
struct LiveCases {
    chat: Vec<ChatMode>,
    receipts: Vec<ReceiptMode>,
    systemone: Vec<nearai_inference_sdk::SigningAlgo>,
}
fn cases() -> LiveCases {
    serde_json::from_str(include_str!("../../go/e2e/testdata/live-cases.json")).unwrap()
}

#[derive(Deserialize)]
struct LiveModel {
    id: String,
    provider: String,
    endpoint: String,
}

fn same_signer(left: &SigningIdentity, right: &SigningIdentity) -> bool {
    left.signing_algo == right.signing_algo
        && left
            .signing_address
            .to_ascii_lowercase()
            .trim_start_matches("0x")
            == right
                .signing_address
                .to_ascii_lowercase()
                .trim_start_matches("0x")
}

fn select_models(json: &str, endpoint: &str) -> Result<Vec<LiveModel>, serde_json::Error> {
    let models: Vec<LiveModel> = serde_json::from_str(json)?;
    let models: Vec<_> = models
        .into_iter()
        .filter(|model| model.endpoint == endpoint)
        .collect();
    assert!(
        !models.is_empty(),
        "Expected representative {endpoint} models"
    );
    Ok(models)
}

#[test]
fn selects_models_by_endpoint() {
    let json = r#"[
        {"id":"near/chat","provider":"near","endpoint":"chat"},
        {"id":"typesafe/decision","provider":"external","endpoint":"systemone"},
        {"id":"anthropic/text","provider":"external","endpoint":"messages"}
    ]"#;
    for (endpoint, id) in [
        ("chat", "near/chat"),
        ("systemone", "typesafe/decision"),
        ("messages", "anthropic/text"),
    ] {
        let models = select_models(json, endpoint).unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, id);
    }
}

fn checked_completion_id(completion: &Value) -> Result<String, Box<dyn Error>> {
    let content = completion["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(
        completion["choices"][0]["finish_reason"].as_str(),
        Some("stop")
    );
    assert!(
        !content.trim().is_empty(),
        "Expected non-empty Chat content"
    );
    completion_id(completion)
}

fn chat_chunks_id(chunks: Vec<Value>) -> Result<String, Box<dyn Error>> {
    let mut id = None;
    let mut content = String::new();
    let mut finish_reason = None;
    for chunk in chunks {
        let chunk_id = completion_id(&chunk)?;
        if let Some(id) = &id {
            assert_eq!(id, &chunk_id);
        } else {
            id = Some(chunk_id);
        }
        content.push_str(
            chunk["choices"][0]["delta"]["content"]
                .as_str()
                .unwrap_or_default(),
        );
        if let Some(reason) = chunk["choices"][0]["finish_reason"].as_str() {
            finish_reason = Some(reason.to_owned());
        }
    }
    assert_eq!(
        finish_reason.as_deref(),
        Some("stop"),
        "SSE must complete without truncation"
    );
    assert!(
        !content.trim().is_empty(),
        "Expected non-empty Chat content"
    );
    id.ok_or_else(|| io::Error::other("SSE has no completion ID").into())
}

fn completion_id(value: &Value) -> Result<String, Box<dyn Error>> {
    value["id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("Chat has no completion ID").into())
}

fn required_env(name: &str) -> Result<String, io::Error> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| io::Error::other(format!("{name} is required for live E2E tests")))
}
