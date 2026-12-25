//! Shared configuration and Chat input for the examples.
use nearai_inference_sdk::CreateChatCompletionParams;
use serde_json::json;
use std::error::Error;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub const MODEL: &str = "z-ai/glm-5.3-flash";
pub const GATEWAY: &str = "https://cloud-api.near.ai/v1/";

pub fn nonempty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

pub fn api_key() -> Result<String> {
    nonempty_env("NEARAI_API_KEY").ok_or_else(|| "NEARAI_API_KEY is required".into())
}

pub fn model() -> String {
    std::env::var("NEARAI_MODEL").unwrap_or_else(|_| MODEL.into())
}

pub fn golden_model() -> String {
    std::env::var("NEARAI_MODEL").unwrap_or_else(|_| "deepseek-ai/DeepSeek-V4.1-Flash-1017".into())
}

pub fn gateway() -> String {
    format!(
        "{}/",
        std::env::var("NEARAI_BASE_URL")
            .unwrap_or_else(|_| GATEWAY.into())
            .trim_end_matches('/')
    )
}

pub fn chat_params_for(model: &str) -> CreateChatCompletionParams {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": "Reply with the word ok."}],
        "max_completion_tokens": 1024
    })
}
