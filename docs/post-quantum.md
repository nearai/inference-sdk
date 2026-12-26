# Post-quantum inference

Select **ML-DSA-65** or **ML-DSA-87** to verify post-quantum signatures.
Enabling E2EE alone keeps the Ed25519 default. The SDK fails the request
if the selected algorithm is unavailable.

| SDK guide | Signing option | Values |
| --- | --- | --- |
| [JavaScript / TypeScript](../js/docs/verification-guide.md#post-quantum-signatures-and-encryption) | `signingAlgo` | `'ml-dsa-65'`, `'ml-dsa-87'` |
| [Python](../py/docs/verification-guide.md#use-a-post-quantum-profile) | `signing_algo` | `'ml-dsa-65'`, `'ml-dsa-87'` |
| [Go](../go/docs/verification-guide.md#post-quantum-signatures-and-encryption) | `SigningAlgo` | `nearai.MLDSA65`, `nearai.MLDSA87` |
| [Rust](../rs/docs/verification-guide.md#ml-dsa-and-x-wing) | `signing_algo` | `SigningAlgo::MlDsa65`, `SigningAlgo::MlDsa87` |

For Python, install the extra with `pip install 'nearai-inference-sdk[pq]'`.

[Client and standalone Chat settings](../examples/README.md#post-quantum-chat) ·
[Classical and post-quantum E2EE](../ARCHITECTURE.md#classical-and-post-quantum-e2ee)

## Choose the signer

**Plaintext** lets the Gateway read the request and response. The SDK
verifies the Gateway and its signature. The receipt cannot identify the
model replica. A policy requiring model evidence or Golden Measurements
prevents the request.

**E2EE v4** encrypts the request for one verified replica. Its hardware
report binds the X-Wing encryption key and ML-DSA signing key to the model
and a fresh challenge. The deployment result includes the Gateway report
and the selected replica's report. The SDK requires a signature from that
replica. With [Golden Measurements](../GOLDEN_MEASUREMENTS.md) enabled, the
client checks both reports before each attempt. Standalone calls check them
when you verify the deployment.

## Verify the response

Finish reading the response or stream. Use the following ID to verify the
receipt on the same client.

| Mode | Endpoints | Receipt lookup ID |
| --- | --- | --- |
| Plaintext | Chat Completions, Text Completions, Responses, Messages | Response or stream ID |
| Plaintext | Embeddings, image generation | `Inference-Id` response header, even if the body has an ID |
| E2EE v4 | Chat Completions, Embeddings, image generation | Decrypted response or stream ID |

Embedding and image generation results expose the lookup ID as `id` (`ID` in Go).
When using raw HTTP, read the ID from the source in the table.

Use the HTTP adapter for Text Completions.
Send JSON POST requests without query parameters. Only Chat supports
encrypted streaming. Omit `stream` for other encrypted endpoints.
ML-DSA excludes OHTTP, E2EE v3 and System One.

For encrypted Chat, the first stream event can lack an ID. Wait for the
first nonempty ID and finish the stream before verification. Each online
check of an encrypted receipt makes at most three signature requests.
The SDK honors `Retry-After` up to two minutes and stops if the server asks
for a longer wait. These lookups never resend inference.

For manual verification, keep the exact request and response bytes,
including stream framing. Encrypted receipts also require the endpoint
path and 16-byte nonce from the prepared request.

## Reuse verified evidence

Without TLS pinning, including in browsers, the client verifies the Gateway
on every encrypted attempt. With pinning, a mismatch fails the request and
forces fresh Gateway verification on the next call.

The client retires the selected key on HTTP 409 with `stale_model_key` or
HTTP 429 or 503 with `ephemeral_replica_unavailable`. The call fails without
replaying the request. The next call selects another verified key without
extending the original expiry, or fetches fresh evidence if none remain.

For standalone calls, select the same ML-DSA algorithm for deployment
verification and plaintext inference. For E2EE, select ephemeral keys
during verification, then pass the verified model key and enable E2EE for
inference. Keep the receipt with its original deployment evidence. The
SDK guides above show how to pin the transport and verify the receipt.
