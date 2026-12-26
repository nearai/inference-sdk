<p align="center">
  <img src="./.github/assets/readme-banner.svg" alt="NEAR AI Inference SDK — Private inference. Verifiable responses." width="100%">
</p>

<p align="center">
  <a href="https://github.com/nearai/inference-sdk/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/nearai/inference-sdk/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="CI status"></a>
  <a href="https://www.npmjs.com/package/@nearai/inference-sdk"><img src="https://img.shields.io/npm/v/@nearai/inference-sdk?style=flat-square&amp;color=0091fd" alt="npm version"></a>
  <a href="https://pypi.org/project/nearai-inference-sdk/"><img src="https://img.shields.io/pypi/v/nearai-inference-sdk?style=flat-square&amp;color=0091fd" alt="PyPI version"></a>
  <a href="https://pkg.go.dev/github.com/nearai/inference-sdk/go"><img src="https://img.shields.io/badge/Go-reference-0091fd?style=flat-square" alt="Go reference"></a>
  <a href="https://crates.io/crates/nearai-inference-sdk"><img src="https://img.shields.io/crates/v/nearai-inference-sdk?style=flat-square&amp;color=0091fd" alt="crates.io version"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-0091fd?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#sdks-and-installation">Install</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="https://github.com/nearai/inference-sdk/releases">Releases</a>
</p>

## NEAR AI Inference SDK

Send Chat Completions, Embeddings, image generation, Responses, Messages and System One requests
through the NEAR AI Cloud Gateway. Verify where your request runs and
who signed the response.

## SDKs and installation

| SDK | Install | Documentation |
| --- | --- | --- |
| [TypeScript / JavaScript](./js/README.md) | `npm install @nearai/inference-sdk` | [Verification](./js/docs/verification-guide.md) · [API](./js/docs/api-reference.md) |
| [Python](./py/README.md) | `pip install nearai-inference-sdk` | [Verification](./py/docs/verification-guide.md) · [API](./py/docs/api-reference.md) |
| [Go](./go/README.md) | `go get github.com/nearai/inference-sdk/go` | [Verification](./go/docs/verification-guide.md) · [API](./go/docs/api-reference.md) |
| [Rust](./rs/README.md) | `cargo add nearai-inference-sdk` | [Verification](./rs/docs/verification-guide.md) · [API](./rs/docs/api-reference.md) |

## How verification works

1. **Check the deployment.** `InferenceClient` verifies the Gateway and, where supported,
   the model. The Gateway uses Intel TDX. Models can use Intel TDX or AMD SEV-SNP.
   Enable [Golden Measurements](./GOLDEN_MEASUREMENTS.md) to check both deployments
   against a signed catalog.
2. **Send the request.** For Chat, Embeddings and image generation, enable end-to-end encryption
   (E2EE) to encrypt the payload for the model. You can also use Oblivious HTTP
   (OHTTP) to encrypt supported requests to the Gateway.
3. **Verify the response.** After reading the full response or stream, check
   the receipt. The [accepted signer](./ARCHITECTURE.md#routing-and-signatures)
   depends on the endpoint, signing algorithm and encryption mode. The result
   identifies the attested model (`provider_tee`) or Gateway (`gateway`).

The default signing algorithm is Ed25519. For [post-quantum inference](./docs/post-quantum.md),
select ML-DSA-65 or ML-DSA-87. Add E2EE v4 to encrypt requests for the
model with X-Wing and verify its signature.

The [client and standalone functions](./ARCHITECTURE.md#client-and-standalone-functions)
share the same inference path. The client reuses verified deployments and
saves receipts by ID. With [standalone Chat](./examples/README.md#what-gets-verified),
you decide when to verify the deployment and pass a fresh receipt for each
response you want to check.

## Documentation

- [Runnable examples](./examples/README.md)
- [SDK architecture](./ARCHITECTURE.md)
- [Migration guide](./MIGRATION.md)
- [Test suites and shared fixtures](./TESTING.md)
- [Live E2E tests](./e2e/README.md)

## License

[MIT](./LICENSE) © NEAR AI.
