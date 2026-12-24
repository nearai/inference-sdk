# Rust examples

Follow the [setup instructions](../README.md#rust-setup), then run these
commands from `examples/example-rs`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](src/verify_model_attestation.rs) | `cargo run --locked --bin verify-model-attestation` |
| [Golden Measurements](src/verify_golden_measurements.rs) | `cargo run --locked --bin verify-golden-measurements` |
| [Offline verification](src/verify_offline.rs) | `cargo run --locked --bin verify-offline` |
| [Cache reuse](src/cache_reuse.rs) | `cargo run --locked --bin cache-reuse` |
| [Models](src/models.rs) | `cargo run --locked --bin models` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](src/chat_completions.rs) | `cargo run --locked --bin chat-completions` |
| [Standalone Chat](src/chat_completions_standalone.rs) | `cargo run --locked --bin chat-completions-standalone` |
| [Chat with reqwest](src/chat_http.rs) | `cargo run --locked --bin chat-http` |
| [Embeddings](src/embeddings.rs) | `cargo run --locked --bin embeddings` |
| [Responses](src/responses.rs) | `cargo run --locked --bin responses` |
| [Messages](src/messages.rs) | `cargo run --locked --bin messages` |
| [System One](src/systemone.rs) | `cargo run --locked --bin systemone` |

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```
