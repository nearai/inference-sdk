# SDK tests

## Offline inference tests

| Endpoint | JavaScript | Python | Go | Rust |
| --- | --- | --- | --- | --- |
| Gateway Chat | [tests](js/test/inference-client.spec.ts) | [tests](py/tests/test_inference_client.py) | [tests](go/inference_client_test.go) | [tests](rs/tests/inference_client.rs) |
| Responses | [tests](js/test/responses.spec.ts) | [tests](py/tests/test_responses.py) | [tests](go/responses_test.go) | [tests](rs/tests/inference/responses.rs) |
| Messages | [tests](js/test/messages.spec.ts) | [tests](py/tests/test_messages.py) | [tests](go/messages_test.go) | [tests](rs/tests/inference/messages.rs) |
| System One | [tests](js/test/systemone.spec.ts) | [tests](py/tests/test_systemone.py) | [tests](go/systemone_test.go) | [tests](rs/tests/inference/systemone.rs) |
| System One compatibility | [tests](js/test/legacy-systemone.spec.ts) | [tests](py/tests/test_legacy_systemone.py) | [tests](go/legacy_test.go) | [tests](rs/tests/inference/legacy.rs) |
| Direct Chat | [tests](js/test/direct-inference-client.spec.ts) | [tests](py/tests/test_direct_inference_client.py) | [tests](go/direct_test.go) | [tests](rs/tests/inference/direct.rs) |
| Inference retries | [tests](js/test/inference-retry.spec.ts) | [tests](py/tests/test_inference_retry.py) | [tests](go/inference_retry_test.go) | [tests](rs/tests/inference/retry.rs) |

The four SDKs share [test fixtures](test-fixtures/).

## Validation

From the language directory, run `pnpm check` for JavaScript or `make check`
for Python, Rust and Go. To test against a deployed Gateway, follow the
[live E2E guide](e2e/README.md).
