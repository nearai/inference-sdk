# Rust examples

Follow the [setup instructions](../README.md#rust-setup), then run these
commands from `examples/example-rs`. See [configuration](../README.md#configuration)
for model and transport options.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](src/gateway/verify_model_attestation.rs) | `cargo run --locked --bin gateway-verify-model-attestation` |
| [Golden Measurements](src/gateway/verify_golden_measurements.rs) | `cargo run --locked --bin gateway-verify-golden-measurements` |
| [Offline verification](src/gateway/verify_offline.rs) | `cargo run --locked --bin gateway-verify-offline` |
| [Cache reuse](src/gateway/cache_reuse.rs) | `cargo run --locked --bin gateway-cache-reuse` |
| [Models](src/gateway/models.rs) | `cargo run --locked --bin gateway-models` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](src/gateway/chat_completions.rs) | `cargo run --locked --bin gateway-chat-completions` |
| [Standalone Chat (JSON)](src/gateway/chat_completions_standalone.rs) | `cargo run --locked --bin gateway-chat-completions-standalone` |
| [Standalone Chat (streaming)](src/gateway/chat_completions_standalone_stream.rs) | `cargo run --locked --bin gateway-chat-completions-standalone-stream` |
| [Chat with reqwest](src/gateway/chat_http.rs) | `cargo run --locked --bin gateway-chat-http` |
| [Embeddings](src/gateway/embeddings.rs) | `cargo run --locked --bin embeddings` |
| [Responses](src/gateway/responses.rs) | `cargo run --locked --bin responses` |
| [Messages](src/gateway/messages.rs) | `cargo run --locked --bin messages` |
| [System One](src/gateway/systemone.rs) | `cargo run --locked --bin systemone` |

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```
