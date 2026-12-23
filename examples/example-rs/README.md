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
| [Cache reuse](src/gateway/cache_reuse.rs) | `cargo run --locked --bin gateway-cache-reuse` |
| [Models](src/gateway/models.rs) | `cargo run --locked --bin gateway-models` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](src/gateway/chat_completions.rs) | `cargo run --locked --bin gateway-chat-completions` |
| [Standalone Chat](src/gateway/chat_completions_bare.rs) | `cargo run --locked --bin gateway-chat-completions-bare` |
| [Manual Chat](src/gateway/chat_completions_manual.rs) | `cargo run --locked --bin gateway-chat-completions-manual` |
| [Chat with reqwest](src/gateway/chat_http.rs) | `cargo run --locked --bin gateway-chat-http` |
| [Embeddings](src/gateway/embeddings.rs) | `cargo run --locked --bin embeddings` |
| [Responses](src/gateway/responses.rs) | `cargo run --locked --bin responses` |
| [Messages](src/gateway/messages.rs) | `cargo run --locked --bin messages` |
| [System One](src/gateway/systemone.rs) | `cargo run --locked --bin systemone` |

## Offline verification

Run [`prepare`](src/gateway/verify_offline.rs) online, then `verify` offline.
Use [trusted archives](../README.md#offline-verification) only.

```sh
cargo run --locked --bin gateway-verify-offline -- prepare evidence.json trusted.json
cargo run --offline --locked --bin gateway-verify-offline -- verify evidence.json trusted.json
```

Keep the original `trusted.json` on the verifier. It contains the challenge
bindings, Gateway TLS fingerprint and trusted NVIDIA public keys. Anyone
who can replace this file can choose those trust inputs.

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```
