# NEAR AI Inference SDK examples

These examples verify deployment evidence before inference and verify the exact
request/response bytes against the response receipt. JSON answers are printed
after verification. SSE text is printed as it arrives, then the receipt is verified
after the stream finishes; verification failures exit with an error.

## Configuration

The model attestation example fetches public reports for `z-ai/glm-5.3-flash`,
downloads the collateral, then passes both to the SDK for verification.
The JavaScript example also verifies `deepseek-ai/DeepSeek-V4.1-Flash-1214`
with the default AMD verifier. Set `NEARAI_MODEL` to run a single model.
No API key is needed.

The Golden Measurements and Gateway bare Chat examples use `deepseek-ai/DeepSeek-V4.1-Flash-1017`.
The Golden Measurements example calls `InferenceClient.verify` to check the Gateway
and model against the latest signed catalog without an API key. To send one Chat
request with the same client, set `NEARAI_API_KEY` and append `--chat` to the
command below (`-- --chat` for Cargo). The client checks Golden Measurements
before sending the prompt even if you omit the explicit `verify` call. A mismatch
stops the request.

For offline verification, pass the original catalog JSON bytes to the
[offline constructor](../GOLDEN_MEASUREMENTS.md#choose-a-catalog-source).
Reserializing the JSON can change the signed bytes.

For Gateway inference examples, use your NEAR AI Cloud API key. For Direct examples,
use an API key accepted by the model endpoint.

```sh
export NEARAI_API_KEY="your-api-key"
```

Set `NEARAI_MODEL` to override an example's default model.

## Entry points

Each Chat, Responses, and Messages entry point runs JSON and SSE. Commands below
run from `examples/example-js`, `examples/example-py`, `examples/example-rs`, or
`examples/example-go`, respectively.

Entry points are grouped under `gateway/` and `direct/` (`src/gateway/` and
`src/direct/` in Rust). All languages share the entry-point names
`chat-completions`, `image-generation`, `systemone`, `messages`, and `responses`.
Standalone verification adds `-bare`. Official SDK integrations add
`-with-<vendor>-sdk`. Python and Rust source filenames use underscores in
place of hyphens.

| Capability | JavaScript | Python | Rust | Go |
| --- | --- | --- | --- | --- |
| Fetch and verify model attestations | `node gateway/verify-model-attestation.ts` | `uv run python -m gateway.verify_model_attestation` | `cargo run --bin gateway-verify-model-attestation` | `go run ./gateway/verify-model-attestation` |
| [Golden Measurements](../GOLDEN_MEASUREMENTS.md) with InferenceClient | `node gateway/verify-golden-measurements.ts` | `uv run python -m gateway.verify_golden_measurements` | `cargo run --bin gateway-verify-golden-measurements` | `go run ./gateway/verify-golden-measurements` |
| Gateway Chat, native client | `node gateway/chat-completions.ts` | `uv run python -m gateway.chat_completions` | `cargo run --bin gateway-chat-completions` | `go run ./gateway/chat-completions` |
| Gateway Chat, standalone verification | `node gateway/chat-completions-bare.ts` | `uv run python -m gateway.chat_completions_bare` | `cargo run --bin gateway-chat-completions-bare` | `go run ./gateway/chat-completions-bare` |
| Gateway Chat, official OpenAI SDK | `node gateway/chat-completions-with-openai-sdk.ts` | `uv run python -m gateway.chat_completions_with_openai_sdk` | — | `go run ./gateway/chat-completions-with-openai-sdk` |
| Image generation | `node gateway/image-generation.ts` | `uv run python -m gateway.image_generation` | `cargo run --bin image-generation` | `go run ./gateway/image-generation` |
| Responses, native client | `node gateway/responses.ts` | `uv run python -m gateway.responses` | `cargo run --bin responses` | `go run ./gateway/responses` |
| Responses, official OpenAI SDK | `node gateway/responses-with-openai-sdk.ts` | `uv run python -m gateway.responses_with_openai_sdk` | — | `go run ./gateway/responses-with-openai-sdk` |
| Messages, native client | `node gateway/messages.ts` | `uv run python -m gateway.messages` | `cargo run --bin messages` | `go run ./gateway/messages` |
| Messages, official Anthropic SDK | `node gateway/messages-with-anthropic-sdk.ts` | `uv run python -m gateway.messages_with_anthropic_sdk` | — | `go run ./gateway/messages-with-anthropic-sdk` |
| System One, native client | `node gateway/systemone.ts` | `uv run python -m gateway.systemone` | `cargo run --bin systemone` | `go run ./gateway/systemone` |
| System One, official TypeSafe SDK | `node gateway/systemone-with-typesafe-sdk.ts` | `uv run python -m gateway.systemone_with_typesafe_sdk` | — | — |
| Direct Chat, native client | `node direct/chat-completions.ts` | `uv run python -m direct.chat_completions` | `cargo run --bin direct-chat-completions` | `go run ./direct/chat-completions` |
| Direct Chat, standalone verification | `node direct/chat-completions-bare.ts` | `uv run python -m direct.chat_completions_bare` | `cargo run --bin direct-chat-completions-bare` | `go run ./direct/chat-completions-bare` |
| Direct Chat, official OpenAI SDK | `node direct/chat-completions-with-openai-sdk.ts` | `uv run python -m direct.chat_completions_with_openai_sdk` | — | `go run ./direct/chat-completions-with-openai-sdk` |

The Gateway Chat `-bare` examples check the verified Gateway and model reports
against the [signed Golden Measurements catalog](../GOLDEN_MEASUREMENTS.md)
before selecting an encryption key. A failed check stops the example before it sends a prompt.

The image generation example uses E2EE v4 with `black-forest-labs/FLUX.2-klein-4B`.
It verifies the receipt when the response includes an ID and prints the image count.

For System One, set `NEARAI_MODEL` to your System One model ID.

### System One images

To locate the main object in a PNG, choose a model that supports Box questions
and set the image path before running the native System One example.

```sh
export NEARAI_MODEL=typesafe/jev-1.14
export NEARAI_IMAGE_PATH=/absolute/path/to/photo.png
```

Unset `NEARAI_IMAGE_PATH` to run the text example again.

### JavaScript setup

Requires Node.js 24.22.1+. Build the local SDK before running examples:

```sh
pnpm --dir js install --frozen-lockfile
pnpm --dir js build
pnpm --dir examples/example-js install --frozen-lockfile
cd examples/example-js
node gateway/chat-completions.ts
```

Package scripts are also available, such as `pnpm start:chat-completions`.

### Python setup

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). The example project
imports the sibling Python SDK through an editable path dependency.

```sh
cd examples/example-py
uv sync --locked
uv run python -m gateway.chat_completions
```

Run Python examples as modules from this directory so they can import the
shared `utils` package.

### Rust setup

The examples use the sibling Rust SDK through a path dependency. See the
[Rust build requirements](../rs/README.md).

```sh
cd examples/example-rs
cargo run --locked --bin gateway-chat-completions
```

### Go setup

Requires Go 1.27.0+. The SDK embeds the DCAP verifier. The example module
replaces the SDK dependency with the sibling source.

```sh
cd examples/example-go
go run ./gateway/chat-completions
```

Replace local path dependencies with released packages when copying an example
out of this repository.

## Shared helpers and tests

Keep reusable example code in each language's helper directory:

| Language | Helpers | Offline tests |
| --- | --- | --- |
| JavaScript | `example-js/utils/` | `example-js/tests/`; run `pnpm check` |
| Python | `example-py/utils/` | `example-py/tests/`; run `uv run python -m unittest discover -s tests` |
| Rust | `example-rs/src/utils/` | Tests alongside their modules; run `cargo test --locked` |
| Go | `example-go/internal/demo/` | Tests alongside their packages; run `go test -race ./...` |

Run these commands from the corresponding language's example directory. Python
example tests are also collected by the SDK's pytest configuration. Credentialed
integration tests are described in the [live E2E guide](../e2e/README.md).

## Direct endpoints

Set `NEARAI_BASE_URL` to the model endpoint. The native and OpenAI examples
enable E2EE. The bare examples send plaintext prompts over standard HTTPS with
attested TLS pinning disabled. They verify the model reports before sending and
the response signature afterward.
