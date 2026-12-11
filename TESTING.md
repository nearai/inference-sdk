# SDK tests

## Compare the SDKs

Shared offline inputs live in [`test-fixtures/`](test-fixtures). Live suites read the
[model list](e2e/models.json) and [scenarios](e2e/live-cases.json) from `e2e/`.

The ordinary inference tests use a local server or transport. Start with the
same row to compare how each SDK calls an endpoint and verifies its receipt.

| Endpoint | JavaScript | Python | Go | Rust |
| --- | --- | --- | --- | --- |
| Gateway Chat | [tests](js/test/inference-client.spec.ts) | [tests](py/tests/test_inference_client.py) | [tests](go/inference_client_test.go) | [tests](rs/tests/inference_client.rs) |
| Responses | [tests](js/test/responses.spec.ts) | [tests](py/tests/test_responses.py) | [tests](go/responses_test.go) | [tests](rs/tests/inference/responses.rs) |
| Messages | [tests](js/test/messages.spec.ts) | [tests](py/tests/test_messages.py) | [tests](go/messages_test.go) | [tests](rs/tests/inference/messages.rs) |
| System One | [tests](js/test/systemone.spec.ts) | [tests](py/tests/test_systemone.py) | [tests](go/systemone_test.go) | [tests](rs/tests/inference/systemone.rs) |
| System One compatibility | [tests](js/test/legacy-systemone.spec.ts) | [tests](py/tests/test_legacy_systemone.py) | [tests](go/legacy_test.go) | [tests](rs/tests/inference/legacy.rs) |
| Direct Chat | [tests](js/test/direct-inference-client.spec.ts) | [tests](py/tests/test_direct_inference_client.py) | [tests](go/direct_test.go) | [tests](rs/tests/inference/direct.rs) |

All four suites read the same [stream endings and expected receipt outcomes](test-fixtures/stream-receipts.json),
[Responses](test-fixtures/responses) and [Messages](test-fixtures/messages) wire samples,
and the legacy System One [response IDs](test-fixtures/systemone-legacy.json) and
[image decision](test-fixtures/systemone-legacy-box.json) and
[invalid requests](test-fixtures/systemone-legacy-invalid-requests.json).
Direct covers a plaintext Chat with a verified receipt and rejection before
sending when attestation fails. Runtime-specific unit tests live with their SDK.

## Unit tests

The four SDKs run the same protocol inputs through their own implementations.
Use the fixtures below when adding a case that applies to all languages.

| Behavior | Common input |
| --- | --- |
| Valid and invalid System One responses, including nullable token counts and Box coordinates | [System One responses](test-fixtures/systemone-responses.json) |
| SSE record boundaries, UTF-8 and event fields | [SSE records](test-fixtures/sse-records.json) |
| Verification of exact request and response bytes for both receipt kinds and signing algorithms | [Response signatures](test-fixtures/response-signatures.json) |
| Encryption, decryption and field binding | [E2EE v3](test-fixtures/e2ee-v3.json) and [E2EE v4](test-fixtures/e2ee-v4.json) |
| Model key binding with and without TLS | [Ephemeral model keys](test-fixtures/ephemeral-model-key.json) |
| Deployment and image provenance | [Deployment](test-fixtures/compose-manager/deployment.json) and [signed bundles](test-fixtures/provenance) |

JavaScript unit tests live in `js/test/`, Python tests in `py/tests/`, and Go
tests next to the package under test. Rust tests private helpers in their own
modules and public APIs in `rs/tests/`.

## Inference retries

The [shared cases](test-fixtures/inference-retry.json) define the endpoints, retry
limits, HTTP responses and expected send counts. Each SDK runs them through its
Gateway client in [JavaScript](js/test/inference-retry.spec.ts),
[Python](py/tests/test_inference_retry.py), [Go](go/inference_retry_test.go) and
[Rust](rs/tests/inference/retry.rs). The encrypted Chat case in each suite
checks that a retry uses a fresh key, delivers the original prompt and produces
a verifiable receipt.

## Validation

From the language directory, run `pnpm check` for JavaScript or `make check`
for Python, Rust and Go. To test against a deployed Gateway, follow the
[live E2E guide](e2e/README.md).
