use futures_util::TryStreamExt;
use nearai_inference_sdk::{
    CompletionSignatureKind, InferenceClient, InferenceClientOptions, SigningAlgo,
};
use serde_json::json;
use std::{error::Error, time::Duration};

pub(super) async fn verify_messages(
    model: &str,
    signing_algo: SigningAlgo,
    ohttp: bool,
) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(super::required_env("NEARAI_API_KEY")?),
        base_url: super::required_env("NEARAI_BASE_URL")?,
        signing_algo,
        ohttp,
        max_retries: 2,
        ..Default::default()
    })?;
    for stream in [false, true] {
        let request = json!({
            "model": model,
            "max_tokens": 256,
            "messages": [{"role": "user", "content": "Reply with the word OK."}],
        });
        let (id, text) = if stream {
            let mut events = client.create_message_stream(request).await?;
            let mut id = None;
            let mut stopped = false;
            let mut stop_reason = None;
            let mut text = String::new();
            while let Some(event) = events.try_next().await? {
                match event["type"].as_str() {
                    Some("message_start") => {
                        id = event["message"]["id"].as_str().map(str::to_owned)
                    }
                    Some("content_block_delta") if event["delta"]["type"] == "text_delta" => text
                        .push_str(
                            event["delta"]["text"]
                                .as_str()
                                .ok_or("missing text delta")?,
                        ),
                    Some("message_delta") => {
                        stop_reason = event["delta"]["stop_reason"].as_str().map(str::to_owned)
                    }
                    Some("message_stop") => stopped = true,
                    _ => {}
                }
            }
            assert!(stopped, "missing message_stop");
            assert_eq!(stop_reason.as_deref(), Some("end_turn"));
            (id.ok_or("missing message_start ID")?, text)
        } else {
            let message = client.create_message(request).await?;
            assert_eq!(message["type"], "message");
            assert_eq!(message["stop_reason"], "end_turn");
            let id = message["id"]
                .as_str()
                .ok_or("missing message ID")?
                .to_owned();
            let text: String = message["content"]
                .as_array()
                .ok_or("missing content")?
                .iter()
                .filter(|block| block["type"] == "text")
                .filter_map(|block| block["text"].as_str())
                .collect();
            (id, text)
        };
        assert!(
            !id.is_empty() && !text.trim().is_empty(),
            "Expected a nonempty complete Messages answer"
        );
        let receipt = tokio::time::timeout(
            Duration::from_secs(15),
            super::integrated::verify_receipt_with_retry(&client, &id),
        )
        .await??;
        assert_eq!(receipt.id, id);
        assert_eq!(receipt.signature.signer.signing_algo, signing_algo);
        assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
        println!("Messages model={model}, stream={stream}, signing_algo={signing_algo}, ohttp={ohttp}: verified Gateway receipt");
    }
    Ok(())
}
