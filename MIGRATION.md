# Migrating from 0.6.0

## Update your client

- **JavaScript** — In Node.js, importing `@nearai/inference-sdk` now enables
  Gateway TLS key pinning by default. To keep the previous Fetch behavior,
  import from `@nearai/inference-sdk/browser`. Existing `/node` imports still work.
- **Python** — Update to [OpenAI 3.x and Anthropic 2.x](py/pyproject.toml).
  When using either provider directly, pass
  [`http_client=client.httpx2_client`](examples/example-py/messages_with_anthropic_sdk.py).
- **Go** — Use `GatewayVerificationOptions` and `GatewayVerificationPolicy` for
  Gateway checks. The old names `VerificationOptions` and `AttestationPolicy`
  now refer to the model types.
- **Rust** — Replace the request builders for Chat, Embeddings, image generation,
  Responses and Messages with [the corresponding client methods](rs/docs/api-reference.md#migration).
  For [raw HTTP](rs/docs/verification-guide.md#native-http), build a
  `reqwest::Request` and pass it to `client.send`.

## Verify deployments

`InferenceClient` still verifies deployments before inference. For explicit
checks, switch to the calls below. The old methods remain as deprecated aliases.

| SDK | 0.6.0 | Recommended call |
| --- | --- | --- |
| [JavaScript](js/docs/api-reference.md#migration) | `client.verify(model)` | `client.verifyDeployment(model)` |
| [Python](py/docs/api-reference.md#migration) | `await client.verify(model)` | `await client.verify_deployment(model)` |
| [Go](go/docs/api-reference.md#migration) | `client.Verify(ctx, model)` | `client.VerifyDeployment(ctx, model)` |
| [Rust](rs/docs/api-reference.md#migration) | `client.verify(model).await` | `client.verify_deployment(model).await` |

Move deployment callbacks into the corresponding Gateway or model policy.
The model callback receives the requested model ID. For individual reports
and signatures, use the standalone fetch functions in place of `AttestationClient`.

**Image Provenance has been removed.** If you need proof of how a container
image was built, verify its build provenance separately.
[Golden Measurements](GOLDEN_MEASUREMENTS.md) checks both Gateway and model
attestations against a signed catalog.

## Embeddings and image generation

Embedding and image generation calls now require a nonempty receipt ID.
Pass the result's `id` (`ID` in Go) directly to response verification.
A response without the required ID fails with `api.invalid_response`.

For plaintext ML-DSA, the SDK uses the Gateway's `Inference-Id` header.
Other modes use the response body ID after any decryption. The HTTP
adapters preserve the original IDs in the headers and body.

## Low-level requests

If you prepare requests yourself, pass the model key returned by deployment
verification. It carries the selected key mode and, for ML-DSA, the X-Wing
encryption key.

The HTTP adapters and E2EE v4 helpers no longer accept `/v1/rerank` or `/v1/score`.
