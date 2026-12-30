# Live E2E tests

These tests send billable requests to check attestation, inference and response
signatures. Use a funded test account. PR checks skip live requests.

## Local use

Set `NEARAI_API_KEY` through your local secret manager or shell and set
`NEARAI_BASE_URL` to the matching environment:

| Environment | `NEARAI_BASE_URL` |
| --- | --- |
| Staging | `https://cloud-stg-api.near.ai/v1` |
| Production | `https://cloud-api.near.ai/v1` |

From the repository root, select the test models with Node.js 24.22.1+.
To run one SDK, set `NEARAI_E2E_LANGUAGE` to `javascript`, `python`, `rust`
or `go` before selecting models.

```sh
export NEARAI_E2E_MODELS="$(node e2e/select-models.mjs)"
```

Run the selected SDK's command from the repository root:

```sh
# Node.js 24.22.1+
cd js
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck:e2e
pnpm test:e2e
```

```sh
# Python 3.12
cd py
uv sync --locked --extra pq
uv run --no-sync pytest e2e -v --tb=short
```

```sh
# Rust stable
cd rs
cargo test --locked --test e2e -- --ignored --nocapture --test-threads=1
```

```sh
# Go 1.27.0+
export CGO_ENABLED=0
go -C go test -tags=e2e ./e2e -v -timeout 15m
```

Run precompiled Go test binaries from the repository root.
Embeddings and image generation run without inference retries. Other tests
allow up to two retries per inference request.

## CI configuration

Set both Actions secrets, `NEARAI_STG_API_KEY` and `NEARAI_PRD_API_KEY`.
The [workflow](../.github/workflows/e2e.yml) tests all four SDKs in both environments
on pushes to `main`, daily at 03:00 UTC and on manual dispatch from `main`.
Failing live tests block releases.

General jobs run in parallel. AMD jobs share one queue across SDKs, environments
and workflow runs to limit concurrent requests for AMD certificates.
The local commands above run both suites.

### Slack failure notifications

For optional failure alerts, create a [Slack incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)
for the destination channel and save its URL as the repository Actions secret
`TEST_ALERTS_SLACK_WEBHOOK_URL`.

A failed configuration or SDK job sends the failed job names and a workflow run link.

## Change a test model

To replace a model, change its `id` in [models.json](models.json) and keep its
provider and endpoints. Keep a non-AMD model first for the shared Chat and
browser entry tests. Live runs skip Chutes and Tinfoil.

Models marked `"amd": true` run only the Chat and Responses modes with the
same flag in [live-cases.json](live-cases.json). Each SDK tests E2EE v4
Chat and Gateway-signed Responses with Ed25519, both as JSON and streams.
Both use `amd_kds_url` for AMD collateral. Chat also checks the SEV-SNP launch
measurement on every model report.

Validate the new ID in both environments.

```sh
node --test e2e/select-models.test.mjs
NEARAI_BASE_URL=https://cloud-stg-api.near.ai/v1 node e2e/select-models.mjs
NEARAI_BASE_URL=https://cloud-api.near.ai/v1 node e2e/select-models.mjs
```

Set `ephemeral` to `true` on a NEAR Chat model in [models.json](models.json) to
also test ephemeral keys. The E2EE v4 cases cover Ed25519, ECDSA and Ed25519
over OHTTP. For both JSON and streaming responses, each SDK checks that the
model signer matches a verified ephemeral key for the requested model.

Set `pq` to `true` on a NEAR Chat model that supports both [post-quantum profiles](../docs/post-quantum.md).
Each SDK tests ML-DSA-65 and ML-DSA-87 with JSON and streaming responses.
Plaintext Chat requires a Gateway receipt and no model evidence. E2EE v4
Chat requires an attested X-Wing key and a receipt signed by the selected model.
These cases run without OHTTP. To run just these cases after selecting
models and preparing the SDKs above, use the following commands from the
repository root.

```sh
node --test --test-name-pattern='^chat/pq_' js/e2e/gateway.test.ts
(cd py && uv run --no-sync pytest e2e/test_gateway.py -k pq_)
CGO_ENABLED=0 go -C go test -tags=e2e ./e2e -run '^TestChat$/^pq_' -count=1
(cd rs && cargo test --locked --test e2e -- --ignored --test-threads=1 chat/pq_)
```

Messages tests use ML-DSA-65 and ML-DSA-87 for NEAR models and retain the
classical signing modes for external models. Both JSON and streaming cases
require visible text, an `end_turn` finish and a matching Gateway receipt.

Embeddings tests send two inputs and verify the receipt for the whole batch.
They cover plaintext and E2EE v4 with Ed25519, ECDSA and ML-DSA-65. Only
plaintext ML-DSA expects a Gateway receipt. The other cases expect a model receipt.

See [live-cases.json](live-cases.json) for each endpoint’s signing and encryption modes.
