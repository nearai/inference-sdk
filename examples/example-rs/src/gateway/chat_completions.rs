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
        ..Default::default()
    })?;
    let model = model();
    client.verify_deployment(&model).await?;
    let request = chat_params_for(&model);

    let completion = client.create_chat_completion(request.clone()).await?;
    let id = completion["id"].as_str().ok_or("missing completion ID")?;
    let verified = client.verify_response(id).await?;
    println!("Verified {:?} response.", verified.signature_kind());
    println!(
        "{}",
        completion["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
    );

    let stream = client.create_chat_completion_stream(request).await?;
    let id = display_chat_stream(stream).await?;
    let verified = client.verify_response(&id).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
