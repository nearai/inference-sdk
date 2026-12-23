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

Run the [Python examples](example-py/README.md) as modules with uv.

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
| `NEARAI_SIGNING_ALGO` | Set to `ecdsa` to switch from Ed25519 for inference. |
| `NEARAI_OHTTP` | Set to `true` with Ed25519 for Chat, Embeddings, Responses or Messages. Manual Chat uses pinned HTTPS. |

### System One images

To locate the main object in a PNG, choose a System One model that supports
Box questions. Set `NEARAI_IMAGE_PATH` to the PNG path and run the native
System One example. Unset it for text questions.

## What gets verified

- The **Models** example shows the public catalog. **Model attestation**
  verifies each report with hardware collateral and the original client binding.
  It checks two models by default, or one if you set `NEARAI_MODEL`.
- **[Golden Measurements](../GOLDEN_MEASUREMENTS.md)** checks the Gateway
  and model reports against a signed catalog. Append `--chat` (`-- --chat`
  with Cargo) to send one JSON request with Ed25519, E2EE off and OHTTP off.
- **Cache reuse** shares verifiers across two clients and two standalone
  calls. Only the first client's two calls share a Gateway nonce. All five
  calls check Golden Measurements.
- **Chat, Responses and Messages** each send a JSON request and a streaming
  request. Treat streamed text as provisional until the stream ends and the
  receipt passes verification.
- **Chat** uses E2EE v4. Standalone Chat also checks Golden Measurements.
  Manual Chat pins the Gateway TLS key, verifies the model reports and checks
  Golden Measurements before selecting an encryption key. It verifies the
  signature over the encrypted request and response bytes. Only a model
  signature identifies the model signer.
- The **Embeddings** example encrypts two inputs with E2EE v4 and prints
  the vector dimensions. It verifies the receipt only if the response
  includes an ID.
- **System One** uses the decision ID from `X-Generation-Id` to verify
  the receipt before printing the result. It supports neither E2EE nor OHTTP.

## Offline verification

Run `prepare` online with a new file path to save the reports, bindings,
hardware collateral, signed catalog and Compose files. Run `verify` offline
with the same language and files. [Rust](example-rs/README.md#offline-verification)
keeps the trust inputs in a separate file.

**Only load files you created and trust.** The verifier relies on the saved
nonces, Gateway TLS fingerprint and any trusted NVIDIA public keys.
Verification checks collateral at the current time. The saved catalog cannot
reflect later revocations, and replay cannot authenticate a new connection.
