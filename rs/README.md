# NEAR AI Inference SDK for Rust

Send Chat Completions, Embeddings, image generation, Responses, Messages and System One requests
through the NEAR AI Cloud Gateway. `InferenceClient` checks the deployment
before inference and lets you verify each response by ID.

## Install

```sh
cargo add nearai-inference-sdk serde_json
cargo add tokio --features macros,rt-multi-thread
```

## Send and verify a Chat completion

Set `NEARAI_API_KEY` in your environment. This request uses end-to-end
encryption (E2EE) and verifies the response before printing the answer.

```rust,no_run
use nearai_inference_sdk::{InferenceClient, InferenceClientOptions};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(std::env::var("NEARAI_API_KEY")?),
        e2ee: true,
        ..Default::default()
    })?;
    let reply = client.create_chat_completion(json!({
        "model": "z-ai/glm-5.3-flash",
        "messages": [{"role": "user", "content": "Hello!"}]
    })).await?;

    let id = reply["id"].as_str().ok_or("missing completion ID")?;
    let verified = client.verify_response(id).await?;
    println!("Signed by {:?}", verified.signature_kind());
    println!("{}", reply["choices"][0]["message"]["content"]);
    Ok(())
}
```

Reuse the client to cache verified deployments. For streaming, read the entire
`create_chat_completion_stream` result before calling `verify_response`.

[Standalone requests](./docs/api-reference.md#standalone-inference) send
directly, without deployment checks. For explicit verification, call
`verify_deployment`, then supply the verified key, transport and a fresh
`ResponseReceipt` to inference. Call `verify_response(&receipt, options)`
with the verified reports and `SignatureSource::Online(&connection)`
to fetch the signature and check the receipt.
[JSON and streaming example](../examples/example-rs/src/bin/chat-completions-standalone.rs)

## Client configuration

| Feature | Default and options |
| --- | --- |
| Gateway and supported model attestation | Enabled, including Gateway TLS binding. |
| [Golden Measurements](../GOLDEN_MEASUREMENTS.md) | Off. [Supply a verifier](./docs/verification-guide.md#golden-measurements) to check signed deployments. |
| Signing algorithm | Ed25519. Select ECDSA or [ML-DSA-65 and ML-DSA-87](./docs/verification-guide.md#ml-dsa-and-x-wing) with `signing_algo`. |
| E2EE | Off. Set `e2ee: true` for supported Chat, Embeddings and image generation models. |
| Oblivious HTTP (OHTTP) | Off. Set `ohttp: true` for Chat, Embeddings, image generation, Responses or Messages with Ed25519. |

To inspect a deployment without sending a prompt, call
`client.verify_deployment(model).await?`. For models without NEAR model attestation,
the SDK verifies only the Gateway by default. E2EE, Golden Measurements
and model policies require verified model evidence.

## Documentation

- [Verification guide](./docs/verification-guide.md)
- [API reference](./docs/api-reference.md)
- [Runnable examples](../examples/README.md#rust-setup)
- [Offline verification](../examples/README.md#offline-verification)
- [Live E2E tests](../e2e/README.md)
- [Rust source guide](./docs/source-guide.md)
