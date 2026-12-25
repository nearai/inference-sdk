# Golden Measurements

Golden Measurements checks the Gateway and model deployments against a
[signed catalog](https://github.com/nearai/golden-measurements/releases/latest).
A mismatch stops the request before the SDK sends your prompt.

> [!WARNING]
> Do not rely on Golden Measurements in production yet. Some deployed models
> still fail verification against the signed catalog.

## Check a deployment

Golden Measurements is off by default. When enabled, it requires model
attestation even with E2EE off. Models without NEAR attestation fail with
`policy.model_attestation_required`.

Set `model` to the model ID you want to check. These calls use the latest
signed production catalog without sending a prompt.

### [JavaScript](examples/example-js/verify-golden-measurements.ts)

```js
import { InferenceClient } from '@nearai/inference-sdk';

const client = new InferenceClient({ goldenMeasurements: true });
const result = await client.verifyDeployment(model);
console.log(result.goldenMeasurements);
```

If CORS blocks GitHub downloads in a browser, use a
[CORS-enabled mirror or a local catalog](#choose-a-catalog-source).
The SDK verifies the signature in either case.

### [Python](examples/example-py/verify_golden_measurements.py)

```python
from nearai_inference_sdk import InferenceClient

async with InferenceClient(golden_measurements=True) as client:
    result = await client.verify_deployment(model)
    print(result.golden_measurements)
```

### [Go](examples/example-go/cmd/verify-golden-measurements/main.go)

Import `github.com/nearai/inference-sdk/go` as `nearai`.

```go
verifier, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
if err != nil {
    return err
}
client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
    GoldenMeasurements: verifier,
})
if err != nil {
    return err
}
defer client.Close()
result, err := client.VerifyDeployment(ctx, model)
if err != nil {
    return err
}
fmt.Println(result.GoldenMeasurements)
```

### [Rust](examples/example-rs/src/bin/verify-golden-measurements.rs)

```rust
use nearai_inference_sdk::{
    DefaultGoldenMeasurementsVerifier, InferenceClient, InferenceClientOptions,
};
use std::sync::Arc;

let client = InferenceClient::with_options(InferenceClientOptions {
    golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
    ..Default::default()
})?;
let result = client.verify_deployment(model).await?;
let golden = result.golden_measurements.unwrap();
println!("{}", golden.digest);
```

## Check verified attestations directly

Pass the verified Gateway and all verified model reports to the standalone
function. It requires at least one model report, including when you supply
a custom verifier.

| SDK | Latest production catalog | [Local catalog](#choose-a-catalog-source) | Reuse a verifier |
| --- | --- | --- | --- |
| [JavaScript](examples/example-js/verify-offline.ts) | `await verifyGoldenMeasurements({ gateway, models })` | Add `catalog` | Add `verifier` |
| [Python](examples/example-py/verify_offline.py) | `await verify_golden_measurements(gateway, models)` | Add `catalog=catalog` | Add `verifier=verifier` |
| [Go](examples/example-go/cmd/verify-offline/main.go) | `nearai.VerifyGoldenMeasurements(ctx, gateway, models, nil)` | Replace `nil` with `catalog` | Replace `nil` with `verifier` |
| [Rust](examples/example-rs/src/bin/verify-offline.rs) | `verify_golden_measurements(&gateway, &models, None).await?` | Pass `Some(&catalog)` | Pass `Some(&verifier)` |

A local catalog works offline. To share downloads across calls or clients,
reuse an online verifier. A custom verifier handles the entire Golden check,
including catalog retrieval, caching and retries.

## Read the result

The result includes the catalog digest, publication time, schema version
and a check for each deployment. The built-in verifier compares application
IDs, VM configurations and container images with the catalog.

| Platform | What the verifier checks |
| --- | --- |
| Intel TDX | OS image hash, MRTD, RTMR0–2 and the `mr-kms` event. |
| AMD SEV-SNP | The signed launch measurement for the OS image and VM configuration in `vm_config`, plus the application ID and Compose hash bound by `HOST_DATA`. |

The Gateway and Compose Manager use Intel TDX. A model can use either platform.
An SNP report identifies a KMS provider without authenticating its measurement.
The result marks that check as `unavailable` in `mrKms` (JavaScript), `mr_kms`
(Python and Rust) or `MRKMS` (Go). A policy that needs the KMS measurement
should require `verified`.

### Compose files and images

External images need an approved SHA-256 digest. If a managed service declares
both `build` and `image`, only `pull_policy: build` allows an image without a
digest. For local builds, the Compose hash covers the build instructions but
cannot establish the resulting image digest.

With Compose Manager, the SDK checks that both reports identify the same
dstack instance and verifies the files and images in the
[action log](https://github.com/nearai/golden-measurements/blob/main/docs/reading.md).
It rejects an SNP model paired with a manager (`unsupported_snp_manager`).

A cloned disk can reuse the instance ID. The log records `compose_up`
attempts without confirming success. It cannot establish which deployment
served a later request or which model weights it loaded.

## Refresh cached data

The client caches verified attestations per model. On every request, the
built-in verifier checks them against its signed catalog. It caches the
catalog for one hour by default and downloads Compose files by digest on
first use. Refreshing the catalog clears its Compose file cache.

Force a refresh to fetch new attestations and a new online catalog. Set the
catalog lifetime to zero to fetch it on every check. A fixed catalog stays
unchanged.

| SDK | Force refresh | Catalog lifetime on the verifier |
| --- | --- | --- |
| JavaScript | `forceRefresh: true` | `catalogCacheTimeToLiveMs` |
| Python | `force_refresh=True` | `catalog_cache_time_to_live_ms` |
| Go | `ForceRefresh: true` | `GoldenMeasurementsOptions.CatalogTTL` (duration pointer) |
| Rust | `VerifyOptions { force_refresh: true }` | `Duration` passed to `DefaultGoldenMeasurementsVerifier::from_url` |

For a catalog mismatch, the verifier refreshes a cached online catalog first.
If the mismatch persists, the client refreshes cached attestations. A mismatch
between reports can refresh only the attestations. Unsupported deployments
fail immediately. Each cached input gets at most one refresh.
A valid signature authenticates the catalog but cannot guarantee it contains
the latest revocations.

## Choose a catalog source

### Use a mirror

Set `url` to the full HTTP(S) URL of the catalog JSON, without a fragment.
The SDK appends `.sigstore.json` to the path and keeps the query string.
The trusted signer remains the production repository's `publish.yml`
workflow on `main`.

| SDK | Create a verifier for a mirror |
| --- | --- |
| JavaScript | `createDefaultGoldenMeasurementsVerifier({ url })` |
| Python | `create_default_golden_measurements_verifier(url=url)` |
| Go | `nearai.CreateDefaultGoldenMeasurementsVerifier(nearai.GoldenMeasurementsOptions{URL: url})` |
| Rust | `DefaultGoldenMeasurementsVerifier::from_url(url, ttl)?` |

### Pin a local catalog

Use the original bytes of `golden-measurements.json` and the
`golden-measurements.json.sigstore.json` bundle from the same release.
Reserializing the JSON can change the signed bytes. For Compose Manager,
pass each required file as a byte array. The SDK matches files by SHA-256.

| SDK | Build the catalog | Create a verifier for the client |
| --- | --- | --- |
| JavaScript | `await GoldenMeasurementsCatalog.fromSigned(catalogJson, signatureBundle, composeFiles)` | `createDefaultGoldenMeasurementsVerifier({ catalog })` |
| Python | `GoldenMeasurementsCatalog.from_signed(catalog_json, signature_bundle, compose_files=compose_files)` | `create_default_golden_measurements_verifier(catalog=catalog)` |
| Go | `nearai.NewGoldenMeasurementsCatalogFromSigned(catalogJSON, signatureBundle, composeFiles)` | `nearai.CreateDefaultGoldenMeasurementsVerifier(nearai.GoldenMeasurementsOptions{Catalog: catalog})` |
| Rust | `GoldenMeasurementsCatalog::from_signed(&catalog_json, &signature_bundle, compose_files)?` | `DefaultGoldenMeasurementsVerifier::from_catalog(catalog)` |

The client still fetches attestations. Supply a new catalog to pick up
revocations and include all required Compose files.

### Prepare an offline check

Fetch a fresh catalog using the verified Gateway and model reports. The SDK
authenticates the catalog and downloads the active Compose files. Pass the
returned catalog directly to the [standalone check](#check-verified-attestations-directly)
to verify the deployment offline.

| SDK | Fetch the catalog | Export the original files |
| --- | --- | --- |
| [JavaScript](examples/example-js/verify-offline.ts) | `await fetchGoldenMeasurementsCatalog({ gateway, models })` | `catalog.exportMaterials()` |
| [Python](examples/example-py/verify_offline.py) | `await fetch_golden_measurements_catalog(gateway, models)` | `catalog.export_materials()` |
| [Go](examples/example-go/cmd/verify-offline/main.go) | `nearai.FetchGoldenMeasurementsCatalog(ctx, gateway, models)` | `catalog.ExportMaterials()` |
| [Rust](examples/example-rs/src/bin/verify-offline.rs) | `fetch_golden_measurements_catalog(&gateway, &models, &source).await?` | `catalog.export_materials()` |

To verify on another device, transfer the exported `GoldenMeasurementsMaterials`
and [load the original bytes](#pin-a-local-catalog) on that device.

### Trust another signing workflow

Set `identity` to the exact certificate URI of the GitHub Actions workflow
you trust. Both the signing certificate and the signed JSON must match it.
The OIDC issuer remains `https://token.actions.githubusercontent.com`.
The SDK requires a v1 catalog with `environment: "prod"` and a direct Sigstore message signature.
If the signed catalog uses another schema, verification stops with
`unsupported_schema_version` and reports the received and supported versions.

| SDK | Online verifier option | Fixed catalog |
| --- | --- | --- |
| JavaScript | `certificateIdentity: identity` | `await GoldenMeasurementsCatalog.fromSigned(catalogJson, signatureBundle, composeFiles, identity)` |
| Python | `certificate_identity=identity` | `GoldenMeasurementsCatalog.from_signed(catalog_json, signature_bundle, compose_files=compose_files, certificate_identity=identity)` |
| Go | `nearai.GoldenMeasurementsOptions{URL: url, CertificateIdentity: identity}` | `nearai.NewGoldenMeasurementsCatalogFromSignedWithIdentity(catalogJSON, signatureBundle, composeFiles, identity)` |
| Rust | `DefaultGoldenMeasurementsVerifier::from_url_with_identity(url, ttl, identity)?` | `GoldenMeasurementsCatalog::from_signed_with_identity(&catalog_json, &signature_bundle, compose_files, identity)?` |
