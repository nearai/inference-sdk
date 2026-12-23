// Send reqwest requests through the SDK's verified Gateway transport.
use example_rs::utils::*;
use nearai_inference_sdk::*;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        signing_algo: algo()?,
        e2ee: true,
        ohttp: ohttp(),
        ..Default::default()
    })?;
    for stream in [false, true] {
        let mut body = chat_params();
        body["stream"] = json!(stream);
        let request = client.chat_request(body)?;
        let response = client.send(request).await?;
        if !response.status.is_success() {
            return Err(format!("Chat request returned HTTP {}", response.status).into());
        }
        let bytes = if stream {
            read_stream(response.body).await?
        } else {
            response.bytes().await?
        };
        let id = completion_id(&bytes, stream)?;
        let verified = client.verify_response(&id).await?;
        println!("Verified {:?} response.", verified.signature_kind());
        display(&bytes, stream)?;
    }
    Ok(())
}
