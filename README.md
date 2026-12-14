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
caller-initiated request chooses another untried verified candidate without
fetching new evidence or extending the expiry. Fresh verification is needed
only after all candidates are exhausted or the TTL expires. Ordinary Gateway
rate limits and unclassified 429/503 responses leave the session intact. Inference
is never automatically replayed. Decoding or verification failures in individual
reports do not exclude other successfully verified candidates; at least one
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

### AMD model attestation

The SDK automatically verifies dstack AMD SEV-SNP v5 model reports. It requires
a VCEK signature, a current AMD revocation list, a KMS-backed dstack
configuration bound to the hardware report, and a compose hash matching the
supplied app compose. GPU and TLS evidence retain their existing requirements.

For `dstack_attestation`, each SDK first authenticates the Intel TDX quote
with its DCAP verifier or the AMD SEV-SNP report with `verify_snp_report`.
Both paths pass the authenticated fields to `verify_deployment`, which checks
the report data and binds the app compose to TDX measurements or SNP HOST_DATA.
Python, TypeScript and Go use the bundled [`snp-tdx-verifier.wasm`](./tools/snp-tdx-verifier-wasm)
for SNP report verification and both deployment checks. Rust runs the shared code directly.

The built-in firmware policy admits AMD EPYC Turin family `0x1a`, model `0x02`,
stepping `0x01`. Reported, committed and launch TCBs must each meet the
component minimums (FMC 1, bootloader 3, TEE 3, SNP 8, microcode 118).
Unknown steppings or lower components fail verification. On AMD, the returned
`UpToDate` status means the report meets this SDK baseline.

The deployment callback receives the authenticated compose hash and 48-byte SNP
launch measurement (hex). Applications can compare these with independently
approved values. The SDK leaves the OS image hash unset for SNP reports.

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
