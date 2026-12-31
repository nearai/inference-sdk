use super::LiveModel;
use futures_util::TryStreamExt;
use nearai_inference_sdk::{
    CompletionSignatureKind, InferenceClient, InferenceClientOptions, SigningAlgo,
};
use serde_json::json;
use std::{error::Error, time::Duration};

pub(super) async fn verify_responses(
    model: &LiveModel,
    signing_algo: SigningAlgo,
    ohttp: bool,
    kds_url: &str,
) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(super::required_env("NEARAI_API_KEY")?),
        base_url: super::required_env("NEARAI_BASE_URL")?,
        ohttp,
        signing_algo,
        max_retries: 2,
        model_verification: model.model_verification(kds_url),
        ..Default::default()
    })?;

    for stream in [false, true] {
        let request = json!({
            "model": model.id,
            "input": "Reply with the word OK.",
            "store": false,
            "max_output_tokens": 1024,

        });

        let result = if stream {
            let mut events = client.create_response_stream(request).await?;
            let mut id = None;
            let mut completed = None;
            while let Some(event) = events.try_next().await? {
                match event["type"].as_str() {
                    Some("response.created") => {
                        id = Some(
                            event["response"]["id"]
                                .as_str()
                                .ok_or("missing response ID")?
                                .to_owned(),
                        )
                    }
                    Some("response.completed") => {
                        assert_eq!(
                            Some(
                                event["response"]["id"]
                                    .as_str()
                                    .ok_or("missing response ID")?
                            ),
                            id.as_deref()
                        );
                        completed = Some(event["response"].clone());
                    }
                    _ => {}
                }
            }
            completed.ok_or("missing response.completed")?
        } else {
            client.create_response(request).await?
        };

        assert_eq!(result["status"], "completed");
        assert!(!result["output"]
            .as_array()
            .ok_or("missing output")?
            .is_empty());

        let id = result["id"].as_str().ok_or("missing response ID")?;
        let receipt = tokio::time::timeout(
            Duration::from_secs(15),
            super::integrated::verify_receipt_with_retry(&client, id),
        )
        .await??;

        assert_eq!(receipt.id, id);
        assert_eq!(receipt.signature.signer.signing_algo, signing_algo);
        assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
        println!(
            "Responses model={}, stream={stream}, ohttp={ohttp}: verified Gateway receipt",
            model.id
        );
    }

    Ok(())
}
