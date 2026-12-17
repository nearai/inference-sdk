# Golden Measurements

Enable Golden Measurements to check the Gateway and supported model deployments
against the [signed production catalog](https://github.com/nearai/golden-measurements/releases/latest)
before sending a prompt. The Gateway uses Intel TDX. Models can use Intel TDX
or AMD SEV-SNP. A mismatch stops the request.

## Check a deployment

Golden checks are off by default. These examples use the latest production
catalog and run the same checks as inference without sending a prompt.
Set `model` to the model ID you plan to use.

### JavaScript

```js
import { InferenceClient } from '@nearai/inference-sdk/node';

const client = new InferenceClient({ goldenMeasurements: true });
const result = await client.verify(model);
console.log(result.goldenMeasurements);
```

In a browser, supply a [fixed catalog](#choose-a-catalog-source) or a CORS-enabled
catalog URL. GitHub release redirects block automatic downloads. The SDK checks
the signature in both cases.

### Python

```python
from nearai_inference_sdk import InferenceClient

async with InferenceClient(golden_measurements=True) as client:
    result = await client.verify(model)
    print(result.golden_measurements)
```

### Go

Import `github.com/nearai/inference-sdk/go` as `nearai`.

```go
client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
    GoldenMeasurements: &nearai.GoldenMeasurementsOptions{},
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

### Rust

Enable the `golden-measurements` Cargo feature.

```rust
use nearai_inference_sdk::{GoldenMeasurementsOptions, InferenceClient, InferenceClientOptions};

let client = InferenceClient::with_options(InferenceClientOptions {
    golden_measurements: Some(GoldenMeasurementsOptions::default()),
    ..Default::default()
})?;
let result = client.verify(model).await?;
println!("{:?}", result.golden_measurements);
```

## Read the result

The result identifies the catalog by digest, publication time and schema version.
It lists the Gateway and each verified model deployment. An empty model list
means only the Gateway was checked.

The SDK checks the application ID, VM configuration and container images.
Every external boot image must include a SHA-256 digest.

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

Force a refresh to fetch the selected model's attestations and the shared
online catalog again. A fixed catalog stays unchanged.

| SDK | Force refresh | Catalog lifetime |
| --- | --- | --- |
| JavaScript | `forceRefresh: true` | `goldenCacheTimeToLiveMs` |
| Python | `force_refresh=True` | `golden_cache_time_to_live_ms` |
| Go | `ForceRefresh: true` | `GoldenMeasurementsOptions.TTL` (duration pointer) |
| Rust | `force_refresh: true` | `GoldenMeasurementsOptions::from_url(url, ttl)` (duration) |

Each cache defaults to one hour. Set its lifetime to zero to disable it.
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

| SDK | Custom URL |
| --- | --- |
| JavaScript | `goldenMeasurements: url` |
| Python | `golden_measurements=url` |
| Go | `GoldenMeasurements: &nearai.GoldenMeasurementsOptions{URL: url}` |
| Rust | `golden_measurements: Some(GoldenMeasurementsOptions::from_url(url, ttl))` |

To pin a local catalog, supply the original JSON and signature bundle from the
same release. For Compose Manager, pass the original file contents, one byte
array per file. The SDK matches them by SHA-256.

| SDK | Client option |
| --- | --- |
| JavaScript | `goldenMeasurements: await GoldenCatalog.fromSigned(document, bundle, composeFiles)` (`Uint8Array` document, string bundle) |
| Python | `golden_measurements=GoldenCatalog(document, bundle, compose_files=files)` (bytes) |
| Go | Pass the catalog from `nearai.NewGoldenCatalog(document, bundle, files)` to `&nearai.GoldenMeasurementsOptions{Catalog: catalog}` |
| Rust | Pass the catalog from `GoldenCatalog::from_signed(&document, &bundle, files)?` to `GoldenMeasurementsOptions::from_catalog(catalog)` (document bytes, UTF-8 bundle) |

The client still fetches attestations. It never updates a fixed catalog or
downloads missing Compose files. Supply a new catalog to pick up revocations.

To trust another GitHub Actions workflow, set `identity` to its exact certificate
URI from a trusted source. This replaces the default identity. Both the signing
certificate and the signed JSON must match it. The OIDC issuer remains
`https://token.actions.githubusercontent.com`. The SDK still requires a v1
catalog with `environment: "prod"`. For a fixed catalog, set the identity when
verifying the files.

| SDK | Online option | Fixed catalog |
| --- | --- | --- |
| JavaScript | `goldenCertificateIdentity: identity` | `await GoldenCatalog.fromSigned(document, bundle, files, identity)` |
| Python | `golden_certificate_identity=identity` | `GoldenCatalog(document, bundle, compose_files=files, certificate_identity=identity)` |
| Go | `&nearai.GoldenMeasurementsOptions{URL: url, CertificateIdentity: identity}` | `nearai.NewGoldenCatalogWithIdentity(document, bundle, files, identity)` |
| Rust | `GoldenMeasurementsOptions::from_url_with_identity(url, ttl, identity)` | `GoldenCatalog::from_signed_with_identity(&document, &bundle, files, identity)?` |
