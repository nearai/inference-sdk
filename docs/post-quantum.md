# Post-quantum inference

Set the Gateway `InferenceClient` signing algorithm to
`ml-dsa-65` or `ml-dsa-87`. Both profiles use the usual request and
response verification methods. The client rejects ML-DSA with System One
or OHTTP before inference.

| Client setting | What the SDK verifies |
| --- | --- |
| E2EE disabled | The Gateway signed the plaintext exchange. The Gateway can read the input and output. |
| E2EE v4 enabled | The attested model signed the encrypted exchange. The SDK uses X-Wing (X25519 and ML-KEM-768) for encryption. |

## Plaintext Gateway receipts

Use this setting when you trust the Gateway to sign the response. A Gateway
receipt does not establish which model ran the request. A policy requiring
model evidence will reject this mode.

Read the complete response or finish the stream. Call `verifyResponse(id)`
in JavaScript, `verify_response(id)` in Python or Rust, or
`VerifyResponse(ctx, id)` in Go on the same client.

- For Chat Completions, Text Completions, Responses and Messages, use the
  completion, response or message ID.
- For Embeddings, Rerank, Score and Image Generations, use the `Inference-Id`
  response header even if the body includes an ID. For embeddings and image generation,
  the client exposes this value as the receipt ID on the result.

## Encrypted model receipts

Enable E2EE v4 and select an ML-DSA algorithm. Enabling E2EE alone keeps
the classical default. The client verifies the Gateway before sending the
API key, then verifies the model before sending the encrypted prompt.
The Gateway and model use separate signing keys. Both must match the
selected algorithm.

Both profiles support Intel TDX and AMD SEV-SNP model attestation.
The SDK checks that the hardware report binds the X-Wing and ML-DSA public
keys to the model and a fresh challenge. Gateway attestation uses Intel TDX.
Use a deployment policy to restrict which workloads you trust.
When configured, Golden Measurements checks the Gateway and the selected
model before inference, including when the model evidence is cached.

For encrypted requests, the client caches verified model evidence and a
TLS-pinned Gateway session for the configured attestation lifetime (one hour
by default). Each new connection must match the attested TLS public key.
A mismatch fails the request. The next attempt must verify the Gateway again.
Browsers and clients without TLS pinning verify the Gateway on every attempt.

Use the client's force-refresh option to refresh both sets of evidence.
Set the attestation lifetime to zero to disable reuse. If you change your
verification policy, create a new client. Each request still uses fresh
encryption keys and requires its own receipt verification.

The model signs the encrypted exchange. **Call the usual response verification
method with the response ID before trusting the result.**

Each request establishes a fresh HPKE context with the model. The client
and model derive the response key from that same context, so the client
doesn't send a separate reply public key. The Gateway authenticates the
account with the API key. HPKE Base doesn't identify the caller to the model.

### Chat Completions

Start with your usual client settings and chat inputs. These examples assume
a non-streaming request. The client verifies every eligible model report and
randomly selects a verified replica for the session. If none pass verification,
the request fails before inference.

If the service returns HTTP 409 with `stale_model_key` or HTTP 429 or 503
with `ephemeral_replica_unavailable`, the SDK retires the selected key.
Your next call selects another verified replica from the cache without
extending its lifetime. The SDK fetches fresh evidence if the cache has
expired or no verified replica remains.
Ordinary rate limits and unclassified 503 responses keep the key in place
and follow the configured retry policy.

### JavaScript and TypeScript

Use the [JavaScript setup](../js/README.md) for browser or Node.js. Use the
Node entry point for TLS pinning. Browsers cannot inspect the peer certificate.

```ts
const client = new InferenceClient({
  ...options,
  e2ee: true,
  signingAlgo: 'ml-dsa-65',
});

const completion = await client.chat.completions.create({ model, messages });
await client.verifyResponse(completion.id);
```

### Python

Follow the [Python setup](../py/README.md) and install the optional `pq`
extra with `pip install -e './py[pq]'` from the repository root.

```python
async with InferenceClient(
    api_key, e2ee=True, signing_algo='ml-dsa-87'
) as client:
    completion = await client.chat.completions.create(model=model, messages=messages)
    await client.verify_response(completion.id)
```

### Go

Use [Go](../go/README.md) `nearai.InferenceOptions` and
`nearai.ChatCompletionsNewParams`. The other algorithm is `nearai.MLDSA87`.

```go
options.E2EE = true
options.SigningAlgo = nearai.MLDSA65
client, err := nearai.NewInferenceClient(options)
if err != nil {
    return err
}
defer client.Close()

completion, err := client.Chat.Completions.New(ctx, params)
if err != nil {
    return err
}
if _, err := client.VerifyResponse(ctx, completion.ID); err != nil {
    return err
}
```

### Rust

Use mutable [Rust](../rs/README.md) `InferenceClientOptions` and a
`serde_json::Value` request. The other algorithm is `SigningAlgo::MlDsa65`.

```rust
use nearai_inference_sdk::{InferenceClient, SigningAlgo};

options.e2ee = true;
options.signing_algo = SigningAlgo::MlDsa87;
let client = InferenceClient::with_options(options)?;

let completion = client.create_chat_completion(payload).await?;
let id = completion["id"].as_str().ok_or("missing response ID")?;
client.verify_response(id).await?;
```

### Streaming and receipt recovery

Use the usual chat streaming interface. Treat events as provisional until
you finish reading the stream and verify the response. Keep the first
nonempty response ID, which may arrive after the first event. An aborted
or truncated stream fails. Without an ID the result remains unverified.

If the receipt is temporarily unavailable, retry the verification method on
the same client with the same ID while the record is cached. The SDK can
repeat the lookup without repeating inference. A signature mismatch is a
verification failure. A plaintext Gateway receipt cannot replace a model receipt.

### Standalone verification

If you handle encryption yourself, use the existing model attestation
verifier with the expected model, ephemeral key mode, signing algorithm and
fresh attestation challenge. Pass the verified result, the `provider_tee`
signature and the exact encrypted request and response bytes to the model
response verifier. For streaming, retain the full wire response.

Keep the endpoint path and 16-byte request nonce from the original encrypted
request. This nonce is distinct from the attestation challenge. Never take
either value from the receipt you are checking.

| SDK | Model response verifier | Original request context |
| --- | --- | --- |
| JavaScript | `verifyModelResponse` | Include `endpointPath` and `requestNonce` in the parameter object. |
| Python | `verify_model_response` | Pass `endpoint_path` and `request_nonce` as keyword arguments. |
| Go | `VerifyModelResponse` | Append a `ModelResponseContext` with `EndpointPath` and `RequestNonce`. |
| Rust | `verify_model_response` | Pass `(&signature, endpoint_path, &request_nonce)` in the signature position. |

`InferenceClient` retains the required context for you. Use the same SDK
API and verification errors as for classical signing algorithms.

### Other encrypted requests

Use the usual embeddings or image generation method and verify the ID from the decrypted result.

To call `/v1/embeddings`, `/v1/rerank`, `/v1/score` or `/v1/images/generations`
directly, send a JSON POST with the exact model name and omit `stream`.
Use `client.fetch` in JavaScript, `client.send` in Python or Rust, or
`client.HTTPClient()` in Go. Read the complete response and verify its
`id` using the same method as for chat.
