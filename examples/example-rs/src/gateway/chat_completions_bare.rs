// Each standalone call keeps a separate receipt, independent of the response ID.
use example_rs::utils::*;
use nearai_inference_sdk::*;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let config = InferenceConfig {
        base_url: gateway(),
        api_key: Some(api_key()?),
        signing_algo: algo()?,
        e2ee: true,
        ohttp: ohttp(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    };
    let request = chat_params_for(&golden_model());

    let receipt = ResponseReceipt::new();
    let options = InferenceOptions {
        config: config.clone(),
        ..Default::default()
    };
    let reply = create_chat_completion(request.clone(), options.with_receipt(&receipt)).await?;
    let verified = verify_response(&receipt).await?;
    println!("Verified {:?} response.", verified.signature_kind());
    println!(
        "{}",
        reply["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
    );

    let stream_receipt = ResponseReceipt::new();
    let options = InferenceOptions {
        config,
        ..Default::default()
    };
    let events =
        create_chat_completion_stream(request, options.with_receipt(&stream_receipt)).await?;
    display_chat_stream(events).await?;
    let verified = verify_response(&stream_receipt).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
