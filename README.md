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

Chat Completions routed through the Gateway support ephemeral model keys with
E2EE v4. Each session randomly selects a verified model key for encryption and
receipt verification. It skips invalid reports and requires at least one eligible
key. Default mode verifies all reports and uses the first eligible key.

A stale key or `ephemeral_replica_unavailable` switches the next attempt to
another verified key. Ordinary rate limits keep the current key. The SDK refreshes
evidence when it runs out of keys or the session expires (one hour by default).

Direct model clients are experimental. See the guides for
[TypeScript](./js/docs/verification-guide.md#use-a-direct-model-endpoint),
[Python](./py/docs/verification-guide.md#direct-model-endpoints),
[Rust](./rs/docs/verification-guide.md#experimental-direct-endpoints), and
[Go](./go/docs/verification-guide.md#experimental-direct-endpoints).

### AMD model attestation

The SDK automatically verifies dstack AMD SEV-SNP v5 model reports. It requires
a VCEK signature and a current AMD revocation list. The verifier checks that
the configuration bound to `HOST_DATA` declares `key_provider: "kms"` and that
its compose hash matches the supplied app compose. This check does not prove
that the KMS released a key. GPU and TLS checks are unchanged.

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

The default policy requires a nonzero launch measurement. To restrict key
selection to known guests, use the deployment callback to reject any signed
launch measurement outside an independently approved set. The callback receives
the 48-byte measurement in hex and the compose hash. The OS image hash is unset.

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
