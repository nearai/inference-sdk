# SDK tests

Run the checks for your SDK from the repository root. They require no API key
and send no inference requests. For billable tests, see the [live E2E guide](e2e/README.md).

The [Node.js TLS test](js/e2e/pinned-tls.spec.ts) uses the `openssl` CLI to
generate a temporary certificate for its local HTTPS server.

```sh
(cd js && pnpm install --frozen-lockfile && pnpm check)
make -C py check
make -C go check
make -C rs check
node --test e2e/select-models.test.mjs
```

## Test suites

| SDK | Offline tests | Live tests | Example checks |
| --- | --- | --- | --- |
| JavaScript | [js/test](js/test/) | [js/e2e](js/e2e/) | [TypeScript](examples/example-js/README.md#local-checks) |
| Python | [py/tests](py/tests/) | [py/e2e](py/e2e/) | [Python](examples/example-py/README.md#local-checks) |
| Go | [Go package tests](go/) | [go/e2e](go/e2e/) | [Go](examples/example-go/README.md#local-checks) |
| Rust | [Unit](rs/src/) and [integration](rs/tests/) | [rs/e2e](rs/e2e/) | [Rust](examples/example-rs/README.md#local-checks) |

The JavaScript live suite runs the browser entry in Node for
[Chat](js/e2e/gateway.test.ts) and [System One](js/e2e/systemone.test.ts).
It expects `tlsBinding.kind` to be `none` for the browser entry and `attested`
for Node. Browser networking and CORS need a real browser test.

## Shared fixtures

Use [shared fixtures](test-fixtures/) for behavior common to all four SDKs.
For a new failure case, check which operation fails and how many requests
the SDK sends.

- [Cloud API inputs](test-fixtures/cloud-api-inputs.json) cover URL and ID
  validation, signer addresses and nonce reuse on Gateway retries.
- [Embeddings and image generation](test-fixtures/inference-batches.json)
  check receipt IDs by signing mode. A missing ID or invalid batch item
  rejects the response before the SDK stores a receipt.
- [Inference retries](test-fixtures/inference-retry.json) and
  [ephemeral key recovery](test-fixtures/ephemeral-model-key.json) distinguish
  client recovery from standalone retries. When the service rejects a key,
  the client can select another verified key. A standalone request keeps
  the supplied key on every attempt.
- [Gateway signatures](test-fixtures/pq-gateway.json), [model bindings](test-fixtures/pq-v4.json)
  and [encrypted exchanges](test-fixtures/pq-interop.json) cover ML-DSA-65
  and ML-DSA-87. If the service rejects a key, the current request stops.
- [PQ replica selection](test-fixtures/pq-replicas.json) checks that any valid
  replica can be used. When none qualify, a key mismatch takes precedence
  over a retryable collateral failure in either order.
- [Malformed streams](test-fixtures/stream-receipts.json) cover Chat,
  Responses and Messages. A signature lookup retry must never resend inference.
- [System One](test-fixtures/systemone-requests.json), [E2EE](test-fixtures/e2ee-requests.json)
  and [OHTTP](test-fixtures/ohttp-transport.json) cover request validation and transport errors.
- [Intel TDX quotes and collateral](test-fixtures/dcap/) and
  [AMD SEV-SNP reports](test-fixtures/turin.scale) exercise offline verification.
  [NVIDIA request](test-fixtures/nvidia-request-errors.json) and
  [payload errors](test-fixtures/nvidia-payload-errors.json) distinguish failed
  fetches from invalid evidence.
- Golden Measurements covers [signed catalogs](test-fixtures/golden-invalid-snapshots.json),
  [refresh](test-fixtures/golden-refresh.json), [retries](test-fixtures/golden-retries.json),
  [boot services](test-fixtures/golden-boot-services.json) and
  [managed images](test-fixtures/golden-managed-pull.json).
