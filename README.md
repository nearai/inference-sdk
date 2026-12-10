<p align="center">
  <img src="./.github/assets/readme-banner.svg" alt="NEAR AI Inference SDK — Private inference. Verifiable responses." width="100%">
</p>

<p align="center">
  <a href="https://github.com/nearai/inference-sdk/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/nearai/inference-sdk/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="CI status"></a>
  <a href="https://www.npmjs.com/package/@nearai/inference-sdk"><img src="https://img.shields.io/npm/v/@nearai/inference-sdk?style=flat-square&amp;color=0091fd" alt="npm version"></a>
  <a href="https://pypi.org/project/nearai-inference-sdk/"><img src="https://img.shields.io/pypi/v/nearai-inference-sdk?style=flat-square&amp;color=0091fd" alt="PyPI version"></a>
  <a href="https://crates.io/crates/nearai-inference-sdk"><img src="https://img.shields.io/crates/v/nearai-inference-sdk?style=flat-square&amp;color=0091fd" alt="crates.io version"></a>
  <a href="https://pkg.go.dev/github.com/nearai/inference-sdk/go"><img src="https://img.shields.io/badge/Go-reference-0091fd?style=flat-square" alt="Go reference"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-0091fd?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#sdks-and-installation">Install</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="https://github.com/nearai/inference-sdk/releases">Releases</a>
</p>

## Why NEAR AI Inference SDK?

Use Chat Completions, Responses, Messages, or System One on NEAR AI Cloud.
You can enable built-in **end-to-end encryption (E2EE)** for supported Chat models.

The client verifies deployments before inference and reuses that verification
across requests. After inference, you can check the response signature against
the exact request and response bytes.

## SDKs and installation

| Language | Install | Get started |
| --- | --- | --- |
| **TypeScript / JavaScript** | `npm install @nearai/inference-sdk` | [Node.js & browser guide](./js/README.md) |
| **Python** | `pip install nearai-inference-sdk` | [Python guide](./py/README.md) |
| **Rust** | `cargo add nearai-inference-sdk` | [Rust guide](./rs/README.md) |
| **Go** | `go get github.com/nearai/inference-sdk/go` | [Go guide](./go/README.md) |

See each language guide for runtime requirements and configuration.

## Inference retries

Gateway and Direct clients send an inference request once by default. A retry
count of 2 allows up to three sends. A request can override the client setting,
including setting it to zero. Enable retries when an additional inference is
acceptable if the server processed a request before the connection failed.

The SDK retries transient network failures, transport timeouts, and HTTP 408,
409, 429 and 5xx. An error response can override the status rule with
`x-should-retry: true` or `false`. The SDK honors a non-negative `retry-after-ms`
or `Retry-After` delay of up to two minutes. A longer delay ends the request.
Otherwise it uses jittered exponential backoff starting at 500 ms and capped
at eight seconds. Cancellation interrupts the wait.

Each attempt rebuilds the request from buffered content, including fresh
encryption when enabled. Verification or decryption failures end the call.
Once a successful stream starts, any later failure is returned to its reader.
When passing a NEAR transport to an external SDK, disable retries on that SDK
so the NEAR client's setting controls the number of sends.

## How verification works

1. **Check the deployment.** The Gateway client verifies Gateway evidence and
   model evidence when supported. Required verification failures stop the request.
2. **Send the request.** Enable E2EE to encrypt Chat content for the model, or OHTTP to
   encrypt supported requests to the Gateway.
3. **Verify the response.** Use the SDK's response verification before using the
   answer. For streaming, consume the entire stream first.

A `provider_tee` receipt is signed by an attested model signer. A `gateway`
receipt is signed by an attested Gateway signer.

Ephemeral model keys are opt-in for model E2EE v4 through the Gateway. In this mode, each new
verification session chooses uniformly among eligible verified model reports
and retains that report for encryption and receipt verification. Response order
expresses no preference. Requests sharing a cached session keep the same key;
refreshing the session makes a new choice. Ephemeral sessions use the configured
attestation TTL (one hour by default). A stale-key response or an explicit
`ephemeral_replica_unavailable` error retires the selected key: the next
attempt chooses another untried verified candidate without
fetching new evidence or extending the expiry. Fresh verification is needed
only after all candidates are exhausted or the TTL expires. Ordinary Gateway
rate limits and unclassified 429/503 responses leave the session intact. Decoding
or verification failures in individual reports do not exclude other successfully verified candidates; at least one
eligible verified key is required. Default key mode retains its existing cache
lifetime, all-report verification, and first-eligible-report selection.

Rust selects this mode with `model_key_mode: Some(ModelKeyMode::Ephemeral)`.
Its public `fetch_model_attestations_with_mode` helper returns the expected mode,
model, and algorithm in `ModelClientBinding` for `verify_model_attestation`.
Manual request helpers accept an explicit mode too: JavaScript `keyMode`, Python
`key_mode`, Go's optional `keyMode` argument, and Rust's
`prepare_e2ee_chat_request_with_key_mode` / `prepare_e2ee_v4_request_with_key_mode`.
Manual helpers restrict ephemeral mode to Gateway Chat Completions with E2EE v4
and canonicalize ECDSA routing pins to the 64-byte public point.

Direct model clients are experimental. See the guides for
[TypeScript](./js/docs/verification-guide.md#use-a-direct-model-endpoint),
[Python](./py/docs/verification-guide.md#direct-model-endpoints),
[Rust](./rs/docs/verification-guide.md#experimental-direct-endpoints), and
[Go](./go/docs/verification-guide.md#experimental-direct-endpoints).

## Documentation

| SDK | Verification guide | API reference |
| --- | --- | --- |
| **TypeScript / JavaScript** | [Encryption, streaming & policies](./js/docs/verification-guide.md) | [Types & methods](./js/docs/api-reference.md) |
| **Python** | [Encryption, streaming & policies](./py/docs/verification-guide.md) | [Types & methods](./py/docs/api-reference.md) |
| **Rust** | [Encryption, streaming & policies](./rs/docs/verification-guide.md) | [Types & methods](./rs/docs/api-reference.md) |
| **Go** | [Encryption, streaming & policies](./go/docs/verification-guide.md) | [Types & methods](./go/docs/api-reference.md) |

- [Runnable examples](./examples/README.md) — native clients, official SDKs, and standalone verification.
- [Live E2E tests](./e2e/README.md) — real-service coverage and CI setup.
- [Release process](./RELEASING.md) — package publishing and maintainer checks.
- [Issues](https://github.com/nearai/inference-sdk/issues) — bug reports and feature requests.

## License

[MIT](./LICENSE) © NEAR AI.
