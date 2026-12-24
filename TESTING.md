# SDK tests

Run `pnpm check` in `js/` or `make check` in `py/`, `go/` or `rs/`.
For billable requests, follow the [live E2E guide](e2e/README.md).

| Behavior | Node.js | Python | Go | Rust |
| --- | --- | --- | --- | --- |
| Chat JSON and SSE receipts | [Offline](js/test/inference-client.spec.ts) · [Live](js/e2e/gateway.test.ts) | [Offline](py/tests/test_inference_client.py) · [Live](py/e2e/test_gateway.py) | [Offline](go/inference_client_test.go) · [Live](go/e2e/gateway_test.go) | [Offline](rs/tests/inference_client.rs) · [Live](rs/e2e/integrated.rs) |
| Default E2EE v4 request header | [Offline](js/test/inference-client.spec.ts) | [Offline](py/tests/test_inference_client.py) | [Offline](go/inference_client_test.go) | [Offline](rs/tests/inference_client.rs) |
| Image generation and receipts | [Offline](js/test/image-generation.spec.ts) | [Offline](py/tests/test_image_generation.py) | [Offline](go/images_test.go) | [Offline](rs/tests/inference/image_generation.rs) |
| Responses JSON and SSE receipts | [Offline](js/test/responses.spec.ts) · [Live](js/e2e/responses.test.ts) | [Offline](py/tests/test_responses.py) · [Live](py/e2e/test_responses.py) | [Offline](go/responses_test.go) · [Live](go/e2e/responses_test.go) | [Offline](rs/tests/inference/responses.rs) · [Live](rs/e2e/responses.rs) |
| Messages JSON and SSE receipts | [Offline](js/test/messages.spec.ts) · [Live](js/e2e/messages.test.ts) | [Offline](py/tests/test_messages.py) · [Live](py/e2e/test_messages.py) | [Offline](go/messages_test.go) · [Live](go/e2e/messages_test.go) | [Offline](rs/tests/inference/messages.rs) · [Live](rs/e2e/messages.rs) |
| System One decisions and receipts | [Offline](js/test/systemone.spec.ts) · [Live](js/e2e/systemone.test.ts) | [Offline](py/tests/test_systemone.py) · [Live](py/e2e/test_systemone.py) | [Offline](go/systemone_test.go) · [Live](go/e2e/systemone_test.go) | [Offline](rs/tests/inference/systemone.rs) · [Live](rs/e2e/systemone.rs) |
| System One compatibility | [Offline](js/test/legacy-systemone.spec.ts) | [Offline](py/tests/test_legacy_systemone.py) | [Offline](go/legacy_test.go) | [Offline](rs/tests/inference/legacy.rs) |
| Direct Chat | [Offline](js/test/direct-inference-client.spec.ts) | [Offline](py/tests/test_direct_inference_client.py) | [Offline](go/direct_test.go) | [Offline](rs/tests/inference/direct.rs) |
| Receipt signer mismatch | [Offline](js/test/response-signature.spec.ts) | [Offline](py/tests/test_response_signature.py) | [Offline](go/response_signature_test.go) | [Offline](rs/tests/response_signature.rs) |
| Inference retries | [Offline](js/test/inference-retry.spec.ts) | [Offline](py/tests/test_inference_retry.py) | [Offline](go/inference_retry_test.go) | [Offline](rs/tests/inference/retry.rs) |
| Golden Measurements | [Offline](js/test/golden-measurements.spec.ts) · [Live](js/e2e/golden-measurements.test.ts) | [Offline](py/tests/test_golden_measurements.py) · [Live](py/e2e/test_golden_measurements.py) | [Offline](go/golden_measurements_test.go) · [Live](go/e2e/golden_measurements_test.go) | [Offline](rs/src/golden_measurements.rs) · [Live](rs/e2e/golden_measurements.rs) |
| Caller-supplied AMD SEV-SNP collateral | [Offline](js/test/snp-collateral.spec.ts) | [Offline](py/tests/test_snp_collateral.py) | [Offline](go/snp_collateral_test.go) | [Offline](rs/src/local_model.rs) |

The [embedded-chain fixture](test-fixtures/turin-with-chain.scale) adds the Turin ASK and VCEK
to the [original envelope](rs/src/dstack/fixtures/turin.scale). Both contain the same signed SNP report.

## Chat verification

The [live cases](e2e/live-cases.json) exercise E2EE v3 and v4 in two ways.
ECDSA calls `verify` before Chat. Ed25519 lets the first request trigger
verification. The v4 Ed25519 case without OHTTP uses the SDK default.
Repeated lookups check that signatures, evidence and verification timestamps
stay stable. Offline tests check request counts and use [malformed streams](test-fixtures/stream-receipts.json)
to test receipt handling across Chat, Responses and Messages.

## Browser-compatible entry

JavaScript also runs three `browser-entry/` cases in Node for
[Chat v3 and v4](js/e2e/gateway.test.ts) and [System One](js/e2e/systemone.test.ts).
The browser entry cannot inspect the peer certificate, so it expects
`tlsBinding.kind` to be `none`. The Node entry expects `attested`.
These tests do not exercise browser networking or CORS.
