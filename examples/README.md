# NEAR AI Inference SDK examples

Start with **Model attestation** to verify public reports without an API key.
To send a prompt, set `NEARAI_API_KEY` and run **Chat**. Inference requests
may incur charges.

## Setup

Choose a language and run its setup commands from the repository root.
Each project uses the SDK in this checkout.

### JavaScript setup

Build the SDK before running the [TypeScript examples](example-js/README.md).
Use a Node.js version supported by the [example project](example-js/package.json).

```sh
pnpm --dir js install --frozen-lockfile
pnpm --dir js build
pnpm --dir examples/example-js install --frozen-lockfile
cd examples/example-js
```

### Python setup

Run the [Python scripts](example-py/README.md) with uv.

```sh
cd examples/example-py
uv sync --locked
```

### Go setup

Install dependencies for the [Go examples](example-go/README.md).

```sh
cd examples/example-go
go mod download
```

### Rust setup

Build the [Rust examples](example-rs/README.md) with Cargo.

```sh
cd examples/example-rs
cargo build --locked --bins
```

## Configuration

| Variable | When to set it |
| --- | --- |
| `NEARAI_API_KEY` | Required for inference, including the optional `--chat` step. |
| `NEARAI_MODEL` | Required for System One. Overrides the example's default model otherwise. |
| `NEARAI_BASE_URL` | Override the Gateway API root, `https://cloud-api.near.ai/v1/`. |

### Post-quantum Chat

Set `NEARAI_MODEL` to a model that supports [ML-DSA and X-Wing](../docs/post-quantum.md).
**Chat** and **Standalone Chat** already enable E2EE v4. In **Chat**, set the
signing algorithm on the client. In **Standalone Chat**, set both options on
the deployment check. The verified model key carries them into each request.

| SDK | Signing algorithm | Standalone key mode |
| --- | --- | --- |
| [TypeScript](example-js/chat-completions.ts) | `signingAlgo: 'ml-dsa-65'` | [`modelKeyMode: 'ephemeral'`](example-js/chat-completions-standalone.ts) |
| [Python](example-py/chat_completions.py) | `signing_algo='ml-dsa-65'` | [`model_key_mode='ephemeral'`](example-py/chat_completions_standalone.py) |
| [Go](example-go/cmd/chat-completions/main.go) | `SigningAlgo: nearai.MLDSA65` | [`ModelKeyMode: "ephemeral"`](example-go/cmd/chat-completions-standalone/main.go) |
| [Rust](example-rs/src/bin/chat-completions.rs) | `signing_algo: SigningAlgo::MlDsa65` | [`model_key_mode: Some(ModelKeyMode::Ephemeral)`](example-rs/src/bin/chat-completions-standalone.rs) |

For ML-DSA-87, change the algorithm suffix from `65` to `87`.
Standalone Chat also checks the deployment against Golden Measurements.

### System One images

To locate the main object in a PNG, choose a System One model that supports
Box questions. Set `NEARAI_IMAGE_PATH` to the PNG path and run the native
System One example. Unset it for text questions.

## What gets verified

- **Model attestation** verifies each report with hardware collateral and
  the original client binding. It checks two models by default, or one if
  you set `NEARAI_MODEL`.
- **[Golden Measurements](../GOLDEN_MEASUREMENTS.md)** checks the Gateway
  and model reports against a signed catalog. Append `--chat` (`-- --chat`
  with Cargo) to send one JSON request without E2EE.
- **Cache reuse** shares verifier instances across two clients and two standalone
  calls so they can reuse hardware collateral and the signed Golden catalog.
- **Chat, Responses and Messages** each send a JSON request and a streaming
  request. Treat streamed text as provisional until the stream ends and the
  receipt passes verification.
- **Chat** and **Standalone Chat** use E2EE v4. **Standalone Chat** verifies
  the Gateway and model reports against Golden Measurements once. It reuses
  the pinned Gateway connection and selected model key. Each request gets
  a fresh receipt. After reading the JSON response or stream, the example
  verifies that receipt against the original deployment evidence.
- **Standalone Chat, step by step** expands the same three stages for one
  encrypted request. It fetches hardware collateral, the Golden catalog and
  the response signature separately so you can see what each local check needs.
- **Embeddings** encrypts two inputs with E2EE v4, verifies the ML-DSA
  model receipt and prints the vector dimensions.
- **Image generation** encrypts a prompt with E2EE v4 and verifies the
  model receipt before reporting the number of images.
- **System One** uses the decision ID from `X-Generation-Id` to verify
  the receipt before printing the result.

## Offline verification

Each step collects its inputs online, then verifies them locally.

1. Fetch the Gateway and model reports and their hardware collateral. Verify
   each report offline with its original client binding.
2. Use the verified reports to fetch the [Golden catalog](../GOLDEN_MEASUREMENTS.md#prepare-an-offline-check)
   and required Compose files. Check the same reports against that catalog offline.
3. Optionally, add `--chat` (`-- --chat` with Cargo) and set `NEARAI_API_KEY`.
   The example sends one Chat request without E2EE, fetches its signature,
   then verifies the receipt offline using the reports from step 1.

If you save the materials for later, protect the original client bindings
and trusted NVIDIA public keys. Verification uses the current time, and a
saved catalog cannot reflect later revocations.
