// Integrated Gateway JSON/SSE, E2EE, and receipt verification.
use example_rs::utils::*;
use nearai_inference_sdk::*;
#[tokio::main]
async fn main() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        signing_algo: algo()?,
        e2ee: true,
        ohttp: ohttp(),
        // Optional: set ohttp: true with Ed25519; both Chat modes stay the same.
        ..Default::default()
    })?;
    let verified = client.verify(&model()).await?;
    println!(
        "Gateway and model attestations verified at {}",
        verified.verified_at
    );
    let completion = client.create_chat_completion(chat_params()).await?;
    let id = completion["id"].as_str().ok_or("missing completion ID")?;
    client.verify_response(id).await?;
    println!(
        "{}",
        completion["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
    );

    let stream = client.create_chat_completion_stream(chat_params()).await?;
    let id = display_chat_stream(stream).await?;
    client.verify_response(&id).await?;
    Ok(())
}
