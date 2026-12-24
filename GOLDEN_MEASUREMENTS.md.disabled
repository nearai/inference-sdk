# Golden Measurements

Enable Golden Measurements to check the Gateway and supported model deployments
against the [signed production catalog](https://github.com/nearai/golden-measurements/releases/latest)
before sending a prompt. The Gateway uses Intel TDX. Models can use Intel TDX
or AMD SEV-SNP. A mismatch stops the request.

> [!WARNING]
> Do not rely on Golden Measurements in production yet. Some deployed models
> still fail verification against the signed catalog.

## Check a deployment

Golden checks are off by default. These examples use the latest production
catalog and run the same checks as inference without sending a prompt.
Set `model` to the model ID you plan to use.

### [JavaScript](examples/example-js/gateway/verify-golden-measurements.ts)

```js
import { createDefaultGoldenMeasurementsVerifier, InferenceClient } from '@nearai/inference-sdk/node';

const verifier = createDefaultGoldenMeasurementsVerifier();
const client = new InferenceClient({ goldenMeasurements: verifier });
const result = await client.verify(model);
console.log(result.goldenMeasurements);
```

In a browser, supply a [fixed catalog](#choose-a-catalog-source) or a CORS-enabled
catalog URL. GitHub release redirects block automatic downloads. The SDK checks
the signature in both cases.

### [Python](examples/example-py/gateway/verify_golden_measurements.py)

```python
from nearai_inference_sdk import InferenceClient, create_default_golden_measurements_verifier

verifier = create_default_golden_measurements_verifier()
async with InferenceClient(golden_measurements=verifier) as client:
    result = await client.verify(model)
    print(result.golden_measurements)
```

### [Go](examples/example-go/gateway/verify-golden-measurements/main.go)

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
result, err := client.Verify(ctx, model)
if err != nil {
    return err
}
fmt.Println(result.GoldenMeasurements)
```

### [Rust](examples/example-rs/src/gateway/verify_golden_measurements.rs)

```rust
use std::sync::Arc;
use nearai_inference_sdk::{DefaultGoldenMeasurementsVerifier, InferenceClient, InferenceClientOptions};

let verifier = Arc::new(DefaultGoldenMeasurementsVerifier::default());
let client = InferenceClient::with_options(InferenceClientOptions {
    golden_measurements: Some(verifier.clone()),
    ..Default::default()
})?;
let result = client.verify(model).await?;
println!("{:?}", result.golden_measurements);
```

## Check verified attestations directly

If you already verified the Gateway and model reports, pass them to the
standalone function before selecting an encryption key. Pass an empty model
list for a Gateway-only check.

| SDK | Latest production catalog | [Local catalog](#choose-a-catalog-source) | Reuse the verifier above |
| --- | --- | --- | --- |
| [JavaScript](examples/example-js/gateway/chat-completions-bare.ts) | `await verifyGoldenMeasurements({ gateway, models })` | Add `catalog` | Add `verifier` |
| [Python](examples/example-py/gateway/chat_completions_bare.py) | `await verify_golden_measurements(gateway, models)` | Add `catalog=catalog` | Add `verifier=verifier` |
| [Go](examples/example-go/internal/demo/demo.go) | `nearai.VerifyGoldenMeasurements(ctx, gateway, models, nil)` | Replace `nil` with `catalog` | Replace `nil` with `verifier` |
| [Rust](examples/example-rs/src/gateway/chat_completions_bare.rs) | `verify_golden_measurements(&gateway, &models, None).await?` | Use `Some(&catalog)` | Use `Some(verifier.as_ref())` |

A standalone check with a local catalog runs offline. Reuse an online verifier
to share its catalog and Compose file cache across calls and clients.

You can supply your own verifier to the standalone function or the client.
It receives the verified Gateway and model reports and takes over the entire
Golden check, including downloads, caching and retries. An error stops inference.

## Read the result

The result identifies the catalog by digest, publication time and schema version.
It lists the Gateway and each verified model deployment. An empty model list
means only the Gateway was checked.

The SDK checks the application ID, VM configuration and container images.
External images must include an approved SHA-256 digest. When a managed
service declares both `build` and `image`, only `pull_policy: build` permits
an image without a digest. For local builds, the Compose file hash covers the
build instructions. It does not attest to the resulting image.

- **Intel TDX** checks the measured OS image hash, MRTD, RTMR0–2 and the
  `mr-kms` event against the catalog.
- **AMD SEV-SNP** uses the OS hash in `vm_config` to find the catalog entry.
  The signed launch digest must match that entry’s `measurement` for the same
  VM configuration. The SDK checks the application ID and Compose hash bound
  by `HOST_DATA`. The report specifies a KMS provider but does not authenticate
  its measurement. The result reports `mrKms` (Python/Rust `mr_kms`, Go `MRKMS`)
  as `unavailable`. Require `verified` if your policy needs that check.

SNP deployments are supported only without Compose Manager. The SDK can verify
only TDX manager quotes, so it rejects an SNP model paired with a manager
even when their instance IDs match (`unsupported_snp_manager`).

For Compose Manager, both reports must authenticate the same dstack instance
ID. A cloned disk may reuse the same ID. The SDK checks the files and images recorded
in the [action log](https://github.com/nearai/golden-measurements/blob/main/docs/reading.md).
A logged `compose_up` can still fail. The check cannot tell you which deployment
served a later request or verify the model weights.

## Refresh cached data

The client caches verified attestations per model. The built-in verifier
caches the signed catalog and reuses Compose files by SHA-256. It checks
each deployment against the catalog on every request, so revocations listed
in that catalog take effect even while both inputs are cached.

A forced refresh fetches the selected model's attestations and the online
catalog again. A fixed catalog stays unchanged.

| SDK | Force refresh | Catalog lifetime on the verifier |
| --- | --- | --- |
| JavaScript | `forceRefresh: true` | `catalogCacheTimeToLiveMs` |
| Python | `force_refresh=True` | `catalog_cache_time_to_live_ms` |
| Go | `ForceRefresh: true` | `GoldenMeasurementsOptions.CatalogTTL` (duration pointer) |
| Rust | `force_refresh: true` | `DefaultGoldenMeasurementsVerifier::from_url(url, catalog_ttl)?` (duration) |

The online catalog cache defaults to one hour. Set its lifetime to zero to
fetch the catalog on every check.
On a mismatch, the client refreshes only the inputs it reused from cache
and checks once more. Download and signature failures stop the request.
Even a forced refresh can return an older signed catalog that omits recent
revocations.

## Choose a catalog source

To use a mirror, set `url` to the full HTTP(S) URL of the catalog JSON.
The SDK appends `.sigstore.json` to the path for the signature bundle and keeps
the same query string. Changing the download host does not change the trusted
signer. The default is the production repository's `publish.yml` workflow on
`main`.

| SDK | Create a verifier for a mirror |
| --- | --- |
| JavaScript | `createDefaultGoldenMeasurementsVerifier({ url })` |
| Python | `create_default_golden_measurements_verifier(url=url)` |
| Go | `nearai.CreateDefaultGoldenMeasurementsVerifier(nearai.GoldenMeasurementsOptions{URL: url})` |
| Rust | `DefaultGoldenMeasurementsVerifier::from_url(url, catalog_ttl)?` |

To pin a local catalog, use the original bytes of `golden-measurements.json` and
the complete `golden-measurements.json.sigstore.json` bundle from the same release.
Reserializing the JSON can change the signed bytes. For Compose Manager, pass
each required file as a byte array. The SDK matches the files by SHA-256.

| SDK | Build the catalog | Create a verifier for the client |
| --- | --- | --- |
| JavaScript | `await GoldenMeasurementsCatalog.fromSigned(catalogJson, signatureBundle, composeFiles)` | `createDefaultGoldenMeasurementsVerifier({ catalog })` |
| Python | `GoldenMeasurementsCatalog.from_signed(catalog_json, signature_bundle, compose_files=compose_files)` | `create_default_golden_measurements_verifier(catalog=catalog)` |
| Go | `nearai.NewGoldenMeasurementsCatalogFromSigned(catalogJSON, signatureBundle, composeFiles)` | `nearai.CreateDefaultGoldenMeasurementsVerifier(nearai.GoldenMeasurementsOptions{Catalog: catalog})` |
| Rust | `GoldenMeasurementsCatalog::from_signed(&catalog_json, &signature_bundle, compose_files)?` | `DefaultGoldenMeasurementsVerifier::from_catalog(catalog)` |

The client still fetches attestations. It never updates a fixed catalog or
downloads missing Compose files. Supply a new catalog to pick up revocations.

To trust another GitHub Actions workflow, set `identity` to its exact certificate
URI from a trusted source. Both the signing certificate and the signed JSON
must match it. The OIDC issuer remains `https://token.actions.githubusercontent.com`.
The SDK requires a v1 catalog with `environment: "prod"` and a direct Sigstore message signature.
If the signed catalog uses another schema, verification stops with
`unsupported_schema_version` and reports the received and supported versions.

| SDK | Online verifier option | Fixed catalog |
| --- | --- | --- |
| JavaScript | `certificateIdentity: identity` | `await GoldenMeasurementsCatalog.fromSigned(catalogJson, signatureBundle, composeFiles, identity)` |
| Python | `certificate_identity=identity` | `GoldenMeasurementsCatalog.from_signed(catalog_json, signature_bundle, compose_files=compose_files, certificate_identity=identity)` |
| Go | `nearai.GoldenMeasurementsOptions{URL: url, CertificateIdentity: identity}` | `nearai.NewGoldenMeasurementsCatalogFromSignedWithIdentity(catalogJSON, signatureBundle, composeFiles, identity)` |
| Rust | `DefaultGoldenMeasurementsVerifier::from_url_with_identity(url, catalog_ttl, identity)?` | `GoldenMeasurementsCatalog::from_signed_with_identity(&catalog_json, &signature_bundle, compose_files, identity)?` |
