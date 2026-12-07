// Experimental direct JSON/SSE with E2EE. Use Gateway clients for production.
use example_rs::utils::*;
use nearai_inference_sdk::*;
#[tokio::main]
async fn main() -> Result<()> {
    // Requires a credential accepted by this endpoint; Gateway keys may differ.
    let client = DirectInferenceClient::with_options(DirectInferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: direct(),
        signing_algo: algo()?,
        e2ee: true,
        ohttp: ohttp(),
        // Optional OHTTP requires Ed25519 and signed configuration.
        ..Default::default()
    })?;
    let verified = client.verify(&model()).await?;
    println!("Verified {} model reports", verified.attestations.len());
    // Direct TLS evidence fetching is disabled; ordinary HTTPS validation applies.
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
