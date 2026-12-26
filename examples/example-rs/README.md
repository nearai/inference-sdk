# Rust examples

Follow the [setup instructions](../README.md#rust-setup), then run these
commands from `examples/example-rs`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](src/bin/verify-model-attestation.rs) | `cargo run --locked --bin verify-model-attestation` |
| [Golden Measurements](src/bin/verify-golden-measurements.rs) | `cargo run --locked --bin verify-golden-measurements` |
| [Offline verification](src/bin/verify-offline.rs) | `cargo run --locked --bin verify-offline` |
| [Cache reuse](src/bin/cache-reuse.rs) | `cargo run --locked --bin cache-reuse` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior. The [post-quantum Chat settings](../README.md#post-quantum-chat)
apply to **Chat** and **Standalone Chat**. The step-by-step example uses Ed25519.

| Example | Command |
| --- | --- |
| [Chat](src/bin/chat-completions.rs) | `cargo run --locked --bin chat-completions` |
| [Standalone Chat](src/bin/chat-completions-standalone.rs) | `cargo run --locked --bin chat-completions-standalone` |
| [Standalone Chat, step by step](src/bin/chat-completions-standalone-detailed.rs) | `cargo run --locked --bin chat-completions-standalone-detailed` |
| [Verify a Chat receipt offline](src/bin/verify-offline.rs) | `cargo run --locked --bin verify-offline -- --chat` |
| [Embeddings](src/bin/embeddings.rs) | `cargo run --locked --bin embeddings` |
| [Image generation](src/bin/image-generation.rs) | `cargo run --locked --bin image-generation` |
| [Responses](src/bin/responses.rs) | `cargo run --locked --bin responses` |
| [Messages](src/bin/messages.rs) | `cargo run --locked --bin messages` |
| [System One](src/bin/systemone.rs) | `cargo run --locked --bin systemone` |

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```
