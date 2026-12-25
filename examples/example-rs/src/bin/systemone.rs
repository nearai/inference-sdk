use base64::{engine::general_purpose::STANDARD, Engine as _};
use example_rs::utils::{api_key, base_url, Result};
use nearai_inference_sdk::*;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(120), run()).await?
}

async fn run() -> Result<()> {
    let api_key = api_key()?;
    let model = std::env::var("NEARAI_MODEL")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or("NEARAI_MODEL is required")?;
    let image_path = std::env::var("NEARAI_IMAGE_PATH")
        .ok()
        .filter(|value| !value.is_empty());
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key),
        base_url: base_url(),
        ..Default::default()
    })?;
    let mut request = SystemOneParams {
        model,
        state: SystemOneContent::Object(
            [(
                "message".into(),
                "I was charged twice for my subscription. Please help.".into(),
            )]
            .into_iter()
            .collect(),
        ),
        questions: [
            (
                "billing".into(),
                SystemOneDecisionQuestion::Noul {
                    instructions: "Is this about billing?".into(),
                    criteria: None,
                },
            ),
            (
                "team".into(),
                SystemOneDecisionQuestion::Choice {
                    instructions: "Which team should handle this?".into(),
                    criteria: [
                        ("billing".into(), Some("Payments and subscriptions".into())),
                        ("support".into(), Some("Technical issues".into())),
                    ]
                    .into(),
                },
            ),
            (
                "urgency".into(),
                SystemOneDecisionQuestion::Score {
                    instructions: "How urgent is this request?".into(),
                    criteria: vec![
                        "Routine".into(),
                        "Needs prompt attention".into(),
                        "Critical".into(),
                    ],
                },
            ),
        ]
        .into(),
        assets: None,
    };
    if let Some(image_path) = image_path {
        let image_base64 = STANDARD.encode(std::fs::read(image_path)?);
        request.state =
            SystemOneContent::Object([("photo".into(), json!("<photo>"))].into_iter().collect());
        request.assets = Some(
            [(
                "<photo>".into(),
                SystemOneImageAsset {
                    asset_type: Some(SystemOneImageAssetType::Image),
                    format: SystemOneImageFormat::Png,
                    data_base64: image_base64,
                },
            )]
            .into(),
        );
        request.questions = [(
            "region".into(),
            SystemOneDecisionQuestion::Box {
                instructions: "the main object in `photo`".into(),
            },
        )]
        .into();
    }
    let result = client.system_one(&request).await?;
    let verified = client.verify_response(&result.decision_id).await?;
    println!(
        "Verified {:?} receipt {}.",
        verified.signature_kind(),
        result.decision_id
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"answers": result.answers, "usage": result.usage}))?
    );
    Ok(())
}
