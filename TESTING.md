# SDK tests

## Layout

| SDK | Test files | Shared setup |
| --- | --- | --- |
| JavaScript | `js/test/*.spec.ts` | Fixture modules in `js/test/` |
| Python | `py/tests/test_*.py` | `py/tests/support/` |
| Rust | `rs/tests/` and `rs/tests/inference/` | `rs/tests/support/` |
| Go | `go/*_test.go` | `go/attestation_fixtures_test.go` and `go/inference_fixtures_test.go` |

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
