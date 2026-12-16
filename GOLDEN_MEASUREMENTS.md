# Golden Measurements

Enable Golden Measurements to check the Gateway and supported model deployments
against the [signed production catalog](https://github.com/nearai/golden-measurements/releases/latest)
before sending a prompt. Each report must match an Intel TDX entry or the
client stops the request.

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

The SDK checks the app, KMS, OS image, VM configuration, TDX registers and
container images. For Compose Manager, it checks the files and images recorded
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
| Rust | `force_refresh: true` | `GoldenMeasurementsOptions.ttl` (duration) |

Each cache defaults to one hour. Set its lifetime to zero to disable it.
On a mismatch, the client refreshes only the inputs it reused from cache
and checks once more. Download and signature failures stop the request.
Even a forced refresh can return an older signed catalog that omits recent
revocations.

## Choose a catalog source

To use a mirror, set `url` to the full HTTP(S) URL of the catalog JSON.
The SDK appends `.sigstore.json` to the path for the signature bundle and keeps
the same query string. Both files must come from the signed production release.

| SDK | Custom URL |
| --- | --- |
| JavaScript | `goldenMeasurements: url` |
| Python | `golden_measurements=url` |
| Go | `GoldenMeasurements: &nearai.GoldenMeasurementsOptions{URL: url}` |
| Rust | `golden_measurements: Some(GoldenMeasurementsOptions { url: Some(url), ..Default::default() })` |

To pin a local catalog, supply the original JSON and signature bundle from the
same release. For Compose Manager, pass the original file contents, one byte
array per file. The SDK matches them by SHA-256.

| SDK | Client option |
| --- | --- |
| JavaScript | `goldenMeasurements: await GoldenCatalog.fromSigned(document, bundle, composeFiles)` (`Uint8Array` document, string bundle) |
| Python | `golden_measurements=GoldenCatalog(document, bundle, compose_files=files)` (bytes) |
| Go | Pass the catalog from `nearai.NewGoldenCatalog(document, bundle)` to `&nearai.GoldenMeasurementsOptions{Catalog: catalog, ComposeFiles: files}` |
| Rust | `GoldenMeasurementsOptions { catalog: Some(GoldenCatalog::from_signed(&document, &bundle)?), compose_files: files, ..Default::default() }` (document bytes, UTF-8 bundle) |

The client still fetches attestations. It never updates a fixed catalog or
downloads missing Compose files. Supply a new catalog to pick up revocations.
