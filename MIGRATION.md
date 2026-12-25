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
- **Rust** — Replace the request builders for Chat, Embeddings, Responses
  and Messages with [their `create_*` methods](rs/docs/api-reference.md#migration).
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

For **plaintext ML-DSA embeddings**, read the receipt ID from the `Inference-Id`
response header. In 0.6.0 the SDK copied that value into the result ID. The
result now keeps the ID from the body, which can differ or be absent.

For **image generation**, replace the 0.6.0 client methods with a JSON
`POST /v1/images/generations` through the client HTTP adapter. This path
requires ML-DSA. There is no equivalent client call for Ed25519 or ECDSA.

| SDK | Access embedding headers | Send an ML-DSA image request |
| --- | --- | --- |
| JavaScript | `client.embeddings.create(...).withResponse()` | `client.fetch(url, init)` |
| Python | `await client.send(request)` | `await client.send(request)` |
| Go | [`option.WithResponseInto(&response)`](go/docs/verification-guide.md#verify-embeddings) | `client.HTTPClient().Do(req)` |
| Rust | `client.send(request).await?` | `client.send(request).await?` |

For both endpoints, [verify ML-DSA receipts](docs/post-quantum.md#verify-the-response)
with `Inference-Id` for plaintext requests and the decrypted response ID for E2EE v4.

## Low-level requests

If you prepare requests yourself, pass the model key returned by deployment
verification. It carries the selected key mode and, for ML-DSA, the X-Wing
encryption key.

The HTTP adapters and E2EE v4 helpers no longer accept `/v1/rerank` or `/v1/score`.
