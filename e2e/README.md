# Live E2E tests

Run the SDKs against staging or production to check deployment attestation,
inference, and response signatures. These tests make billable requests and
require a funded test account.

## Local use

Set `NEARAI_API_KEY` through your local secret manager or shell and set
`NEARAI_BASE_URL` to the matching environment:

| Environment | `NEARAI_BASE_URL` |
| --- | --- |
| Staging | `https://cloud-stg-api.near.ai/v1` |
| Production | `https://cloud-api.near.ai/v1` |

Install Node.js 24.22.1 or later, then validate the fixed models once from the repository root.
Set `NEARAI_E2E_LANGUAGE` to `javascript`, `python`, `rust`, or `go` to select
one SDK's suites; the default selects all available suites.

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
uv sync --locked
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

Run precompiled Go E2E binaries from the repository root.

Live tests allow two retries per inference request.

Ordinary unit-test commands exclude the live suites. PR CI checks their source
without making live requests.

## CI configuration

Add `NEARAI_STG_API_KEY` and `NEARAI_PRD_API_KEY` as repository Actions secrets.
Both are required. Each test job receives only its environment's key.

The [Live E2E workflow](../.github/workflows/e2e.yml) runs all four SDKs against
both environments after pushes to `main`, daily at 03:00 UTC, and on manual
dispatch from `main`. Releases test all four SDKs in both environments and
block publication on failure.

### Slack failure notifications

For optional failure alerts, create a [Slack incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)
for the destination channel and save its URL as the repository Actions secret
`TEST_ALERTS_SLACK_WEBHOOK_URL`.

A failed configuration or SDK job sends the failed job names and a workflow run link.

## Coverage

To replace a model, change its `id` in [models.json](models.json) and keep its
provider and endpoints. The first NEAR Chat model is the default for shared
encryption and client tests. Validate the new ID in both environments.

```sh
node --test e2e/select-models.test.mjs
NEARAI_BASE_URL=https://cloud-stg-api.near.ai/v1 node e2e/select-models.mjs
NEARAI_BASE_URL=https://cloud-api.near.ai/v1 node e2e/select-models.mjs
```

The selector checks each configured model ID and its capabilities against `/model/list`.

See [live-cases.json](live-cases.json) for each endpoint’s signing and encryption modes.
