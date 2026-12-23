//! System One types returned by the original decision API.
use crate::ApiError;
use crate::{
    inference::systemone::types::deserialize_json_number_field, utils::errors::input,
    InferenceClient, InferenceError, SystemOneContent, SystemOneImageAsset,
};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SystemOneQuestion {
    Noul {
        instructions: SystemOneContent,
        #[serde(skip_serializing_if = "Option::is_none")]
        criteria: Option<BTreeMap<String, SystemOneContent>>,
    },
    Choice {
        instructions: SystemOneContent,
        criteria: BTreeMap<String, Option<SystemOneContent>>,
    },
    Score {
        instructions: SystemOneContent,
        criteria: Vec<SystemOneContent>,
    },
    Box {
        instructions: SystemOneContent,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemOneRequest {
    pub model: String,
    pub state: SystemOneContent,
    pub questions: BTreeMap<String, SystemOneQuestion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets: Option<BTreeMap<String, SystemOneImageAsset>>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SystemOneAnswer {
    Noul {
        #[serde(deserialize_with = "deserialize_json_number_field")]
        noul: f64,
        #[serde(flatten)]
        extra: BTreeMap<String, Value>,
    },
    Choice {
        choice: String,
        #[serde(deserialize_with = "deserialize_json_number_field")]
        confidence: f64,
        #[serde(deserialize_with = "deserialize_json_number_field")]
        probabilities: BTreeMap<String, f64>,
        #[serde(flatten)]
        extra: BTreeMap<String, Value>,
    },
    Score {
        #[serde(deserialize_with = "deserialize_json_number_field")]
        score: f64,
        #[serde(deserialize_with = "deserialize_json_number_field")]
        confidence: f64,
        #[serde(deserialize_with = "deserialize_json_number_field")]
        probabilities: BTreeMap<String, f64>,
        legend: BTreeMap<String, SystemOneContent>,
        #[serde(flatten)]
        extra: BTreeMap<String, Value>,
    },
    Box {
        #[serde(rename = "box", deserialize_with = "deserialize_json_number_field")]
        bounds: SystemOneBoxCoordinates,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_json_number_field"
        )]
        confidence: Option<f64>,
        #[serde(flatten)]
        extra: BTreeMap<String, Value>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemOneBoxCoordinates {
    pub top: f64,
    pub bottom: f64,
    pub left: f64,
    pub right: f64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemOneUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemOneResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub model: String,
    pub answers: BTreeMap<String, SystemOneAnswer>,
    pub usage: SystemOneUsage,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
/// Unverified decision data. Call verify_response(decision_id) before using it.
#[derive(Clone, Debug)]
pub struct SystemOneResult {
    pub data: SystemOneResponse,
    pub decision_id: String,
}

pub(crate) fn decode_response(bytes: &[u8]) -> Result<SystemOneResponse, ApiError> {
    let invalid = || ApiError::InvalidResponse {
        path: "systemone".into(),
        expected: "a valid System One response".into(),
        actual: "missing or invalid".into(),
    };
    let response: SystemOneResponse = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if response.model.is_empty() {
        return Err(invalid());
    }
    let probability = |p: f64| (0.0..=1.0).contains(&p);
    for answer in response.answers.values() {
        let valid = match answer {
            SystemOneAnswer::Noul { noul, .. } => probability(*noul),
            SystemOneAnswer::Choice {
                confidence,
                probabilities,
                ..
            } => probability(*confidence) && probabilities.values().all(|p| probability(*p)),
            SystemOneAnswer::Score {
                score,
                confidence,
                probabilities,
                ..
            } => {
                score.is_finite()
                    && probability(*confidence)
                    && probabilities.values().all(|p| probability(*p))
            }
            SystemOneAnswer::Box {
                bounds, confidence, ..
            } => {
                [bounds.top, bounds.bottom, bounds.left, bounds.right]
                    .iter()
                    .all(|coordinate| coordinate.is_finite())
                    && confidence.is_none_or(f64::is_finite)
            }
        };
        if !valid {
            return Err(invalid());
        }
    }
    Ok(response)
}

impl InferenceClient {
    /// Send one plaintext System One decision and retain exact bytes for verify_response.
    #[allow(deprecated)]
    #[deprecated(note = "use InferenceClient::system_one instead")]
    pub async fn systemone_create<T: serde::Serialize>(
        &self,
        request: &T,
    ) -> Result<crate::SystemOneResult, InferenceError> {
        self.systemone_create_with_headers(request, HeaderMap::new())
            .await
    }
    #[allow(deprecated)]
    #[deprecated(note = "use InferenceClient::system_one_with_headers instead")]
    pub async fn systemone_create_with_headers<T: serde::Serialize>(
        &self,
        request: &T,
        headers: HeaderMap,
    ) -> Result<crate::SystemOneResult, InferenceError> {
        let body = self.inference.system_one_body(request)?;
        let value: Value = serde_json::from_slice(&body)
            .map_err(|_| input("systemone", "expected JSON object"))?;
        if !value.is_object() || value.get("stream").is_some() {
            return Err(input("systemone", "streaming is unsupported").into());
        }
        let model = value
            .get("model")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| input("model", "missing model"))?;
        let (data, decision_id) = self
            .inference
            .send_system_one(model, body, headers, decode_response)
            .await?;
        Ok(SystemOneResult { data, decision_id })
    }
}
