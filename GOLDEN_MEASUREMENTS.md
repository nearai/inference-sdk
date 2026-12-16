# Golden Measurements for Gateway inference

Enable Golden Measurements on an InferenceClient to check production Intel TDX attestations against the [signed catalog](https://github.com/nearai/golden-measurements/releases/latest). The check is off by default. It runs alongside the existing attestation policy before the client sends a prompt. A failed check stops the request. Chat response types stay the same.

A v1 catalog can contain both Intel TDX and AMD SEV-SNP shapes. The TDX verifier skips SEV-SNP shapes and requires a matching TDX shape for each checked report.

Use `verify(model)` to inspect the evidence without sending a prompt. The Golden result includes the catalog SHA-256 digest, publication time, schema version, and a summary for the Gateway and each verified model report. An empty model list means only the Gateway was checked.

## Enable verification and refresh the catalog

Each example requests the latest signed catalog while allowing the client to reuse an unexpired attestation for `model`. Omit the refresh flag for normal use.

### JavaScript

```js
import { InferenceClient } from '@nearai/inference-sdk/node';

const client = new InferenceClient({ goldenMeasurements: true });
const result = await client.verify(model, { forceRefreshGolden: true });
console.log(result.goldenMeasurements);
```

### Python

```python
from nearai_inference_sdk import InferenceClient

async with InferenceClient(golden_measurements=True) as client:
    result = await client.verify(model, force_refresh_golden=True)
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
result, err := client.VerifyWithOptions(ctx, model, nearai.VerifyOptions{
    ForceRefreshGolden: true,
})
if err != nil {
    return err
}
fmt.Println(result.GoldenMeasurements)
```

### Rust

Enable the `golden-measurements` Cargo feature.

```rust
use nearai_inference_sdk::{GoldenOptions, InferenceClient, InferenceClientOptions, VerifyOptions};

let client = InferenceClient::with_options(InferenceClientOptions {
    golden_measurements: Some(GoldenOptions::default()),
    ..Default::default()
})?;
let result = client.verify_with_options(model, VerifyOptions {
    force_refresh_golden: true,
    ..Default::default()
}).await?;
println!("{:?}", result.golden_measurements);
```

## Refresh behavior

The client caches attestations per model and shares one signed catalog across models. Both default to one hour. Set a lifetime to zero to disable retention. Each verification matches the evidence against the catalog again, including validity and revocation times. A newly published revocation becomes visible when the client loads the updated catalog.

A valid signature authenticates the catalog but cannot prove it is the newest release. Even a forced refresh can return an older signed catalog that omits later revocations. If a refresh fails, the current request fails.

| SDK | Refresh attestation | Refresh online catalog | Catalog lifetime |
| --- | --- | --- | --- |
| JavaScript | `forceRefresh` | `forceRefreshGolden` | `goldenCacheTimeToLiveMs` |
| Python | `force_refresh` | `force_refresh_golden` | `golden_cache_time_to_live_ms` |
| Go | `ForceRefresh` | `ForceRefreshGolden` | `GoldenOptions.TTL` (duration pointer) |
| Rust | `force_refresh` | `force_refresh_golden` | `GoldenOptions.ttl` (duration) |

Set both flags to refresh both inputs. If a match fails, the client refreshes only the inputs it took from cache and tries the match once more. For example, if a new catalog rejects a cached attestation, the client requests fresh evidence for that model. If the fresh evidence still fails, inference stops. Download failures, invalid signatures, and missing or corrupted Compose files do not trigger this retry.

## Supply a fixed catalog

Use the original bytes of `golden-measurements.json` and its `.sigstore.json` bundle from the same release. Reformatting the JSON changes the signed bytes. For Compose Manager reports, supply a map from each lowercase SHA-256 hex digest to the original Compose file bytes.

| SDK | Client option |
| --- | --- |
| JavaScript | `goldenMeasurements: { document, bundle, composeFiles }` with a Uint8Array document and a string bundle |
| Python | `golden_measurements=GoldenMeasurements(document, bundle, compose_files=files)` with both inputs as bytes |
| Go | Call `nearai.NewGoldenMeasurements(document, bundle)` with byte slices, check the error, then pass `GoldenMeasurements: &nearai.GoldenOptions{Catalog: catalog, ComposeFiles: files}` |
| Rust | Set `GoldenOptions { catalog: Some(GoldenMeasurements::from_signed(&document, &bundle)?), compose_files: files, ..Default::default() }` with document bytes and a UTF-8 bundle string |

The client never replaces a fixed catalog or downloads missing Compose files, even on a forced Golden refresh. Supply a new catalog to pick up later releases. The normal attestation flow can still use the network.

## What the result covers

The client verifies the release signature against the publishing workflow and checks the application ID, KMS measurement, OS image, VM configuration, TDX registers, and image digests against the v1 production catalog.

For Compose Manager, the client follows the [catalog reading rules](https://github.com/nearai/golden-measurements/blob/main/docs/reading.md). For each file, the latest recorded `compose_up` or `compose_down` determines whether the file is included. The client checks the path and digest against the catalog, verifies the file bytes, then checks the referenced image digests. Online clients can reuse verified file contents by digest across catalog refreshes.

This check relies on the attested action log. A recorded `compose_up` can precede an unsuccessful deployment. The result does not establish which deployment served a later request or verify model weights.
