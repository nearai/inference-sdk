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
uv sync --locked --extra pq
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

- Chat verifies the deployment explicitly or on the first request.
- Messages verifies Gateway signatures for JSON and streaming responses.
  NEAR models use ML-DSA-65 and ML-DSA-87 without encryption or OHTTP.
  External models use the standard receipt cases.
- Embeddings tests send two inputs and verify the receipt for the whole batch.
  They cover plaintext and E2EE v4 with Ed25519, ECDSA and ML-DSA-65. Only
  plaintext ML-DSA expects a Gateway receipt. The other cases expect a model receipt.
- Image generation sends an encrypted prompt, checks for one image and
  verifies the model's Ed25519 signature using the returned ID.

Embeddings and image generation run without inference retries. Other tests
allow up to two retries per inference request. A pending signature can trigger
up to five lookups without resending the prompt. Encrypted ML-DSA cases use
the SDK's three lookup attempts.

The Golden Measurements case runs only when `NEARAI_BASE_URL` matches
`golden_measurements.base_url`. It checks the Gateway and model reports
against the signed catalog without sending a prompt.

### Run only the post-quantum Chat cases

The four `pq_` cases cover [ML-DSA-65 and ML-DSA-87](../docs/post-quantum.md)
with and without E2EE v4. Each checks JSON and streaming responses without
OHTTP. Plaintext Chat requires a Gateway receipt and no model evidence.
Encrypted Chat requires an attested X-Wing key and a signature from the
selected model.

After selecting models and preparing the SDK, run its command from the
repository root.

```sh
node --test --test-name-pattern='^chat/pq_' js/e2e/gateway.test.ts
(cd py && uv run --no-sync pytest e2e/test_gateway.py -k pq_)
CGO_ENABLED=0 go -C go test -tags=e2e ./e2e -run '^TestChat$/^pq_' -count=1
(cd rs && cargo test --locked --test e2e -- --ignored --test-threads=1 chat/pq_)
```

## Change a test model

Replace the `id` in [models.json](models.json), keeping the provider and
endpoints. The first NEAR Chat model is the default for shared client tests.
Set these flags on NEAR Chat models that support the corresponding features.

- `amd` checks the AMD SEV-SNP launch measurement.
- `ephemeral` adds E2EE v4 cases with ephemeral Ed25519 and ECDSA keys.
- `pq` selects the model for all four post-quantum Chat cases. The model must
  support both ML-DSA profiles and X-Wing.

Validate the selector locally, then check both public catalogs.

```sh
node --test e2e/select-models.test.mjs
NEARAI_BASE_URL=https://cloud-stg-api.near.ai/v1 node e2e/select-models.mjs
NEARAI_BASE_URL=https://cloud-api.near.ai/v1 node e2e/select-models.mjs
```
