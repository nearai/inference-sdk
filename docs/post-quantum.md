# Post-quantum inference

**Unreleased.** Use an SDK build that includes the PQ methods and a compatible
model. For Python, install the `pq` extra with `pip install -e './py[pq]'`
from the repository root.

Use the Gateway `InferenceClient` when you want the model to sign the encrypted
exchange. The client verifies Gateway and model evidence, encrypts the request
with X-Wing (X25519 and ML-KEM-768) under E2EE v4, and verifies the model's
ML-DSA receipt before returning. Configure a deployment policy to restrict
which workloads you trust. Hardware attestation still has its own trust chain.

Choose `ml-dsa-65` or `ml-dsa-87` for each call. Both use the same encryption.
Setting the ordinary E2EE option alone keeps classical signing. OHTTP is
unsupported for these calls.

## Make a request

Start with the Gateway client from your language's setup guide. Pass a JSON
object named `payload` with the exact model name and the endpoint's usual
input fields. The examples use Chat Completions. You can also use
`/v1/embeddings`, `/v1/rerank`, `/v1/score`, or `/v1/images/generations`.
Omit the `stream` field for those four routes.

### JavaScript and TypeScript

Follow the [JavaScript setup](../js/README.md). Use the Node entry point for
Gateway TLS pinning. Browser Fetch cannot inspect the peer certificate.

```ts
const results = await client.pqRequest('/v1/chat/completions', payload, {
  algorithm: 'ml-dsa-65',
});
```

### Python

Use the async client from the [Python setup](../py/README.md).

```python
results = await client.pq_request(
    '/v1/chat/completions', payload, algorithm='ml-dsa-87'
)
```

### Go

With the [Go client](../go/README.md), pass the request as `json.RawMessage`.
The final argument is an optional event callback.

```go
results, err := client.PQRequest(ctx, "/v1/chat/completions", payload, "ml-dsa-65", nil)
if err != nil {
    return err
}
```

### Rust

With the [Rust client](../rs/README.md), use a `serde_json::Value` and pass
a closure for stream events.

```rust
use nearai_inference_sdk::pq_v4::Profile;

let results = client
    .pq_request("/v1/chat/completions", &payload, Profile::MlDsa87, |_| {})
    .await?;
```

## Handle the result

A successful call returns a list containing one JSON result or the ordered
stream events. For streaming Chat Completions, set `stream` to true and use
`onEvent` in JavaScript, `on_event` in Python, or the final callback in Go
and Rust. Treat previews as provisional until the call succeeds. An abort,
a missing end frame, or a signature mismatch fails verification.

If inference finishes but the receipt is unavailable, the SDK retains the
output and a verification record. Keep both private. **Do not repeat the
inference POST to recover a receipt.** If the record has an ID, retry
`GET /v1/signature/{id}` with the saved algorithm as `signing_algo`. Verify
the returned receipt against the original record before using the result.
Without an ID the result remains unverified.

| SDK | Where to find the record and output | Verify a later receipt |
| --- | --- | --- |
| JavaScript | `PQError` with code `receipt_unavailable`, fields `record` and `values` | `verifyPQReceipt(record, receipt)` |
| Python | `PQError` with code `receipt_unavailable`, fields `record` and `values` | `verify_pq_receipt(record, receipt)` |
| Go | `*PQError` with code `receipt_unavailable`, fields `Record` and `Values` | `record.Verify(receiptJSON)` |
| Rust | `ApiError::PQReceiptUnavailable { record, values }` | Check the signer kind, then call `record.verify` with the algorithm, address, signed text, and decoded signature bytes. |

For Gateway requests, require `signature_kind=provider_tee` when recovering a
model receipt. A plaintext Gateway receipt authenticates the Gateway's own
request and response bytes. It has a separate verification flow and cannot
replace the model receipt.
