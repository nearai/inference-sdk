# Golden Measurements

Enable Golden Measurements to check the Gateway and supported model deployments
against the [signed production catalog](https://github.com/nearai/golden-measurements/releases/latest)
before sending a prompt. Each report must match an Intel TDX entry or the
client stops the request.

## Check a deployment

Set `model` to the model ID you plan to use. These examples run the same checks
as inference without sending a prompt.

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
    GoldenMeasurements: &nearai.GoldenOptions{},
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
use nearai_inference_sdk::{GoldenOptions, InferenceClient, InferenceClientOptions};

let client = InferenceClient::with_options(InferenceClientOptions {
    golden_measurements: Some(GoldenOptions::default()),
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

The client caches attestations per model and shares one catalog across models.
Both expire after an hour by default. Set a lifetime to zero to disable caching.

| SDK | Refresh attestation | Refresh online catalog | Catalog lifetime |
| --- | --- | --- | --- |
| JavaScript | `forceRefresh` | `forceRefreshGolden` | `goldenCacheTimeToLiveMs` |
| Python | `force_refresh` | `force_refresh_golden` | `golden_cache_time_to_live_ms` |
| Go | `ForceRefresh` | `ForceRefreshGolden` | `GoldenOptions.TTL` (duration pointer) |
| Rust | `force_refresh` | `force_refresh_golden` | `GoldenOptions.ttl` (duration) |

On a mismatch, the client refreshes only the inputs it reused from cache
and checks once more. Download and signature failures stop the request.
Even a forced refresh can return an older signed catalog that omits recent
revocations.

## Use a fixed catalog

Supply the original bytes of `golden-measurements.json` and its `.sigstore.json`
bundle from the same release. For Compose Manager, map each lowercase SHA-256
hex digest to the original file bytes.

| SDK | Client option |
| --- | --- |
| JavaScript | `goldenMeasurements: { document, bundle, composeFiles }` (`Uint8Array` document, string bundle) |
| Python | `golden_measurements=GoldenMeasurements(document, bundle, compose_files=files)` (bytes) |
| Go | Pass the catalog from `nearai.NewGoldenMeasurements(document, bundle)` to `&nearai.GoldenOptions{Catalog: catalog, ComposeFiles: files}` |
| Rust | `GoldenOptions { catalog: Some(GoldenMeasurements::from_signed(&document, &bundle)?), compose_files: files, ..Default::default() }` (document bytes, UTF-8 bundle) |

The client still fetches attestations. It never updates a fixed catalog or
downloads missing Compose files. Supply a new catalog to pick up revocations.
