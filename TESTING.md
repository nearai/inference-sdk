# SDK tests

Run `pnpm check` in `js/` or `make check` in `py/`, `go/` or `rs/`.
For billable requests, follow the [live E2E guide](e2e/README.md).

| Test suite | JavaScript | Python | Go | Rust |
| --- | --- | --- | --- | --- |
| Gateway Chat | [tests](js/test/inference-client.spec.ts) | [tests](py/tests/test_inference_client.py) | [tests](go/inference_client_test.go) | [tests](rs/tests/inference_client.rs) |
| Responses | [tests](js/test/responses.spec.ts) | [tests](py/tests/test_responses.py) | [tests](go/responses_test.go) | [tests](rs/tests/inference/responses.rs) |
| Messages | [tests](js/test/messages.spec.ts) | [tests](py/tests/test_messages.py) | [tests](go/messages_test.go) | [tests](rs/tests/inference/messages.rs) |
| System One | [tests](js/test/systemone.spec.ts) | [tests](py/tests/test_systemone.py) | [tests](go/systemone_test.go) | [tests](rs/tests/inference/systemone.rs) |
| System One compatibility | [tests](js/test/legacy-systemone.spec.ts) | [tests](py/tests/test_legacy_systemone.py) | [tests](go/legacy_test.go) | [tests](rs/tests/inference/legacy.rs) |
| Direct Chat | [tests](js/test/direct-inference-client.spec.ts) | [tests](py/tests/test_direct_inference_client.py) | [tests](go/direct_test.go) | [tests](rs/tests/inference/direct.rs) |
| Inference retries | [tests](js/test/inference-retry.spec.ts) | [tests](py/tests/test_inference_retry.py) | [tests](go/inference_retry_test.go) | [tests](rs/tests/inference/retry.rs) |

[Shared fixtures](test-fixtures/)

## Live coverage

All four SDKs run the [shared cases](e2e/live-cases.json). Plaintext Chat calls
`verify` first. Encrypted Chat lets the first request trigger verification.
Repeated lookups check that signatures, evidence and verification timestamps
stay stable. The offline suites cover Direct Chat, malformed streams and exact
request counts.

JavaScript also runs the browser-compatible entry in Node for E2EE v3 and v4
Chat (JSON and SSE) and System One. It expects `tlsBinding.kind` to be `none`.
These tests do not exercise browser networking or CORS.
