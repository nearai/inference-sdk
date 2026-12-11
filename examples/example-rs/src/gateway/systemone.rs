use base64::{engine::general_purpose::STANDARD, Engine as _};
use example_rs::utils::*;
use nearai_inference_sdk::typesafe::{
    json, SystemOneContent, SystemOneImageAsset, SystemOneImageAssetType, SystemOneImageFormat,
    SystemOneParams, SystemOneQuestion,
};
use nearai_inference_sdk::*;

async fn run() -> Result<()> {
    let model = std::env::var("NEARAI_MODEL")?;
    let image_path = std::env::var("NEARAI_IMAGE_PATH").ok();
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        signing_algo: algo()?,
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
                SystemOneQuestion::Noul {
                    instructions: "Is this about billing?".into(),
                    criteria: None,
                },
            ),
            (
                "team".into(),
                SystemOneQuestion::Choice {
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
                SystemOneQuestion::Score {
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
            SystemOneQuestion::Box {
                instructions: "the main object in `photo`".into(),
            },
        )]
        .into();
    }
    let result = client.system_one(&request).await?;
    let receipt = client.verify_response(&result.decision_id).await?;
    println!(
        "Verified {:?} receipt {}.",
        receipt.signature_kind(),
        result.decision_id
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"answers": result.answers, "usage": result.usage}))?
    );
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(120), run()).await?
}
