# SDK tests

Run `pnpm check` in `js/` or `make check` in `py/`, `go/` or `rs/`.
For billable requests, follow the [live E2E guide](e2e/README.md).

| Behavior | Node.js | Python | Go | Rust |
| --- | --- | --- | --- | --- |
| Chat JSON and SSE receipts | [Offline](js/test/inference-client.spec.ts) · [Live](js/e2e/gateway.test.ts) | [Offline](py/tests/test_inference_client.py) · [Live](py/e2e/test_gateway.py) | [Offline](go/inference_client_test.go) · [Live](go/e2e/gateway_test.go) | [Offline](rs/tests/inference_client.rs) · [Live](rs/e2e/integrated.rs) |
| Default E2EE v4 request header | [Offline](js/test/inference-client.spec.ts) | [Offline](py/tests/test_inference_client.py) | [Offline](go/inference_client_test.go) | [Offline](rs/tests/inference_client.rs) |
| Embedding receipts (model and Gateway) | [Live](js/e2e/embeddings.test.ts) | [Live](py/e2e/test_embeddings.py) | [Live](go/e2e/embeddings_test.go) | [Live](rs/e2e/embeddings.rs) |
| Image generation and receipts | [Offline](js/test/image-generation.spec.ts) | [Offline](py/tests/test_image_generation.py) | [Offline](go/images_test.go) | [Offline](rs/tests/inference/image_generation.rs) |
| Image generation and model receipt | [Live](js/e2e/images.test.ts) | [Live](py/e2e/test_images.py) | [Live](go/e2e/images_test.go) | [Live](rs/e2e/images.rs) |
| Responses JSON and SSE receipts | [Offline](js/test/responses.spec.ts) · [Live](js/e2e/responses.test.ts) | [Offline](py/tests/test_responses.py) · [Live](py/e2e/test_responses.py) | [Offline](go/responses_test.go) · [Live](go/e2e/responses_test.go) | [Offline](rs/tests/inference/responses.rs) · [Live](rs/e2e/responses.rs) |
| Messages JSON and SSE receipts | [Offline](js/test/messages.spec.ts) · [Live](js/e2e/messages.test.ts) | [Offline](py/tests/test_messages.py) · [Live](py/e2e/test_messages.py) | [Offline](go/messages_test.go) · [Live](go/e2e/messages_test.go) | [Offline](rs/tests/inference/messages.rs) · [Live](rs/e2e/messages.rs) |
| System One decisions and receipts | [Offline](js/test/systemone.spec.ts) · [Live](js/e2e/systemone.test.ts) | [Offline](py/tests/test_systemone.py) · [Live](py/e2e/test_systemone.py) | [Offline](go/systemone_test.go) · [Live](go/e2e/systemone_test.go) | [Offline](rs/tests/inference/systemone.rs) · [Live](rs/e2e/systemone.rs) |
| System One compatibility | [Offline](js/test/legacy-systemone.spec.ts) | [Offline](py/tests/test_legacy_systemone.py) | [Offline](go/legacy_test.go) | [Offline](rs/tests/inference/legacy.rs) |
| Receipt signer mismatch | [Offline](js/test/response-signature.spec.ts) | [Offline](py/tests/test_response_signature.py) | [Offline](go/response_signature_test.go) | [Offline](rs/tests/response_signature.rs) |
| Invalid ML-DSA receipt signatures | [Offline](js/test/response-signature.spec.ts) | [Offline](py/tests/test_response_signature.py) | [Offline](go/response_signature_test.go) | [Offline](rs/tests/response_signature.rs) |
| Inference retries | [Offline](js/test/inference-retry.spec.ts) | [Offline](py/tests/test_inference_retry.py) | [Offline](go/inference_retry_test.go) | [Offline](rs/tests/inference/retry.rs) |
| Caller-supplied AMD SEV-SNP collateral | [Offline](js/test/snp-collateral.spec.ts) | [Offline](py/tests/test_snp_collateral.py) | [Offline](go/snp_collateral_test.go) | [Offline](rs/src/local_model.rs) |

The [embedded-chain fixture](test-fixtures/turin-with-chain.scale) adds the Turin ASK and VCEK
to the [original envelope](rs/src/dstack/fixtures/turin.scale). Both contain the same signed SNP report.

The [ML-DSA receipt vectors](test-fixtures/pq-receipts.json) cover Gateway and model receipts for both profiles.
They include signatures made with another key, a nonempty context and HashML-DSA, plus edits that
change or resize a valid signature. Every SDK must return `signature.invalid` for each one.
Regenerate them with `node js/test/generate-pq-receipts.mjs`.

## Chat verification

The [live cases](e2e/live-cases.json) exercise E2EE v3 and v4 in two ways.
With default model keys, ECDSA calls `verify` before Chat. Ed25519 lets the first request trigger
verification. The v4 Ed25519 case without OHTTP uses the SDK default.
Repeated lookups check that signatures and evidence stay stable.

Both ML-DSA profiles cover plaintext Gateway receipts and encrypted model
receipts. Encrypted ML-DSA lookups timestamp each call to `verify`, so the tests
compare the cached Gateway and model evidence directly. Other Chat cases
also check that the verification timestamp stays stable.

Offline tests check request counts and use [malformed streams](test-fixtures/stream-receipts.json)
to test receipt handling across Chat, Responses and Messages.

## Browser-compatible entry

JavaScript also runs three `browser-entry/` cases in Node for
[Chat v3 and v4](js/e2e/gateway.test.ts) and [System One](js/e2e/systemone.test.ts).
The browser entry cannot inspect the peer certificate, so it expects
`tlsBinding.kind` to be `none`. The Node entry expects `attested`.
These tests do not exercise browser networking or CORS.
