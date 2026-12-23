# Live E2E tests

These tests send billable inference requests and verify deployment evidence
and response signatures. For checks without credentials, see [SDK tests](../TESTING.md).

## Local use

Set `NEARAI_API_KEY` for a funded test account and `NEARAI_BASE_URL` for the
matching environment.

| Environment | `NEARAI_BASE_URL` |
| --- | --- |
| Staging | `https://cloud-stg-api.near.ai/v1` |
| Production | `https://cloud-api.near.ai/v1` |

From the repository root, use [the project's Node.js version](../js/.nvmrc)
to validate [models.json](models.json) against the public catalog. Repeat
this step when switching environments.

```sh
NEARAI_E2E_MODELS="$(node e2e/select-models.mjs)" && export NEARAI_E2E_MODELS
```

Run one block from the repository root.

```sh
# JavaScript
cd js
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck:e2e
pnpm test:e2e
```

```sh
# Python
cd py
uv sync --locked
uv run --no-sync pytest e2e -v --tb=short
```

```sh
# Go
CGO_ENABLED=0 go -C go test -tags=e2e ./e2e -count=1 -v -timeout 15m
```

```sh
# Rust
cargo test --manifest-path rs/Cargo.toml --locked --test e2e -- --ignored --test-threads=1
```

## Test cases

[Live cases](live-cases.json) define the signing and encryption modes.
Chat verifies the deployment explicitly or on the first request. The Embeddings
test checks for one nonempty vector and a nonempty ID when present. An ID
alone does not guarantee a signature is available.

The tests allow two inference retries and up to five lookups for a pending signature.

The Golden Measurements case runs only when `NEARAI_BASE_URL` matches
`golden_measurements.base_url`. It checks the Gateway and model reports
against the signed catalog without sending a prompt.

## Change a test model

Replace the `id` in [models.json](models.json), keeping the provider and
endpoints. The first NEAR Chat model is the default for shared client tests.
For NEAR Chat, `ephemeral` enables additional E2EE v4 cases with ephemeral
model keys and `amd` checks the SNP launch measurement.

Validate the selector locally, then check both public catalogs.

```sh
node --test e2e/select-models.test.mjs
NEARAI_BASE_URL=https://cloud-stg-api.near.ai/v1 node e2e/select-models.mjs
NEARAI_BASE_URL=https://cloud-api.near.ai/v1 node e2e/select-models.mjs
```
