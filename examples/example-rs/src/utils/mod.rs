//! Shared configuration and Chat input for the examples.
use nearai_inference_sdk::{CreateChatCompletionParams, DEFAULT_NEAR_AI_CLOUD_BASE_URL};
use serde_json::json;
use std::error::Error;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn nonempty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

pub fn api_key() -> Result<String> {
    nonempty_env("NEARAI_API_KEY").ok_or_else(|| "NEARAI_API_KEY is required".into())
}

pub fn base_url() -> String {
    nonempty_env("NEARAI_BASE_URL").unwrap_or_else(|| DEFAULT_NEAR_AI_CLOUD_BASE_URL.into())
}

pub fn model_or(fallback: &str) -> String {
    nonempty_env("NEARAI_MODEL").unwrap_or_else(|| fallback.into())
}

pub fn chat_params(model: &str) -> CreateChatCompletionParams {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": "Reply with the word ok."}],
        "max_completion_tokens": 1024
    })
}
