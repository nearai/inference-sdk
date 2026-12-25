# Rust verification guide

`InferenceClient` verifies deployments before inference. Standalone inference
sends directly with the options you provide. Call `verify_response` after
reading the reply to check who signed the request and response bytes.

The [quickstart](../README.md) covers installation. These examples run in
an async function returning `Result<(), Box<dyn std::error::Error>>`. They
share the following imports and model ID.

```rust
use nearai_inference_sdk::*;
use serde_json::json;
use std::sync::Arc;

let model = "z-ai/glm-5.3-flash";
```

For inference, set `NEARAI_API_KEY` and use this setup for each example.
The streaming example also needs `futures-util`.

```rust
let api_key = std::env::var("NEARAI_API_KEY")?;
let client = InferenceClient::new(api_key.clone())?;
let request = json!({
    "model": model,
    "messages": [{"role": "user", "content": "Hello!"}]
});
```

## Verify a deployment

To inspect the deployment without sending a prompt or supplying an API key,
use a standalone check. For a client you plan to reuse, call
`client.verify_deployment(model).await?` to populate its session cache.

```rust
let report = verify_deployment(model, VerifyDeploymentOptions::default()).await?;
println!("Gateway TCB status: {:?}", report.gateway.evidence.tcb_status);
println!("Verified model reports: {}", report.models.len());
```

The Gateway report request uses a fresh nonce and omits `Authorization`,
`api-key` and `x-api-key`. Keep secrets out of other headers. The SDK
verifies the Intel TDX quote and pins the Gateway's attested TLS key before
checking model capabilities.

With Ed25519 or ECDSA, models with `provider_type == "vllm"` and
`attestation_supported == true` require at least one report and a matching
signing key. Messages can use a report for the requested algorithm without a
public key because it never pins a model route. Every report must pass by
default. Other models use Gateway-only verification.
Golden Measurements, model policies and `model_key_mode: Some(ModelKeyMode::Ephemeral)`
require model evidence. A client with E2EE enabled also requires model evidence.
Standalone checks return the selected `model_key` whenever a model is verified.
Choose encryption when sending the request.

## Verify a response

```rust
let reply = client.create_chat_completion(request).await?;
let id = reply["id"].as_str().ok_or("missing completion ID")?;
let verified = client.verify_response(id).await?;
match verified.signature_kind() {
    CompletionSignatureKind::Gateway => println!("Gateway signed the response"),
    CompletionSignatureKind::ProviderTee => {
        println!("Matching model reports: {}", verified.attestations.len());
    }
}
println!("{}", reply["choices"][0]["message"]["content"]);
```

To require a model signature, check for `ProviderTee` before using the
answer. For classical signatures, the client checks the key selected for that
request and returns every verified report sharing its signing address and
algorithm. Encrypted ML-DSA returns the selected model report.

For [standalone inference](../../examples/example-rs/src/bin/chat-completions-standalone.rs),
verify the deployment separately and pass a fresh `ResponseReceipt` for
each call. For both JSON and streaming responses, use
[`SignatureSource::Online(&connection)`](api-reference.md#standalone-inference)
to fetch the signature during verification. A model signature must match
the verified evidence and, if pinned, the model key, algorithm and key mode
used for that request.

### Streaming

Consume the complete stream before awaiting verification in the same task.
This standalone example verifies the deployment once, pins the Gateway TLS
key, and encrypts to the selected model key. It buffers text until the
signature succeeds.

```rust
use futures_util::TryStreamExt;

let deployment = verify_deployment(model, VerifyDeploymentOptions::default()).await?;
let GatewayTlsBinding::Attested { spki_fingerprint } = &deployment.gateway.tls_binding else {
    return Err("missing Gateway TLS binding".into());
};
let mut connection = CloudApiOptions::new(api_key);
connection.http_client = Some(create_pinned_tls_client(std::slice::from_ref(spki_fingerprint))?);

let receipt = ResponseReceipt::new();
let options = ChatCompletionOptions {
    connection: connection.clone(),
    e2ee: true,
    model_key: deployment.model_key,
    receipt: Some(&receipt),
    ..Default::default()
};
let mut events = create_chat_completion_stream(request, options).await?;
let mut answer = String::new();
while let Some(event) = events.try_next().await? {
    if let Some(text) = event["choices"][0]["delta"]["content"].as_str() {
        answer.push_str(text);
    }
}
verify_response(&receipt, VerifyResponseOptions {
    signature: SignatureSource::Online(&connection),
    gateway: &deployment.gateway,
    models: &deployment.models,
}).await?;
println!("{answer}");
```

The returned stream owns its connection and can move to another task.
`receipt.id()` and `verify_response` return `api.completion_not_found`
until the first valid ID is recorded. From then on, `receipt.id()` returns
immediately and verification can wait for the reader in a separate task.
Dropping an unfinished stream or encountering a body error fails the pending
receipt before the SDK checks the signature.

| Stream | What completes it |
| --- | --- |
| Chat | A valid ID and `[DONE]` or clean end of stream |
| [Responses](../../examples/example-rs/src/bin/responses.rs) | A valid `response.id` and a lifecycle end event, `[DONE]` or clean end of stream |
| [Messages](../../examples/example-rs/src/bin/messages.rs) | A single `message_start` carrying `message.id` followed by `message_stop` |
| E2EE v4 Chat | An authenticated `encrypted_end` with the expected count, then `[DONE]`. Only whitespace may follow |
| OHTTP | Successful validation of the final outer chunk as well as the inner stream |

A valid Responses receipt can authenticate `response.incomplete` or
`response.failed`. Check the generation status before using its output.

### Embeddings and System One

With Ed25519 or ECDSA, an [embedding](../../examples/example-rs/src/bin/embeddings.rs)
can succeed without an ID. Even if an ID is present, the service may have
no signature for it. If your application requires a signature, use the
vectors only after verification succeeds.

For plaintext ML-DSA Embeddings, use `client.send` to read the `Inference-Id`
response header, or obtain it from `receipt.id()?` on a standalone call.
The JSON body retains its original ID.

```rust
let vectors = client.create_embedding(json!({
    "model": "Qwen/Qwen3-Embedding-0.6B",
    "input": ["hello", "world"],
    "encoding_format": "float"
})).await?;
let id = vectors["id"].as_str().ok_or("embedding has no receipt ID")?;
client.verify_response(id).await?;
println!("{}", vectors["data"][0]["embedding"]);
```

For [System One](../../examples/example-rs/src/bin/systemone.rs), call
`client.system_one(&params).await?`. Use
`client.verify_response(&decision.decision_id).await?` before acting on
`decision.answers`. The ID comes from the `X-Generation-Id` header.

## Native HTTP

Use `send` to inspect the response status, headers or byte stream while
keeping the SDK's verification and encryption. The request builders return
ordinary `reqwest::Request` values.

```rust
let mut http = client.chat_request(request)?;
http.headers_mut().insert("accept", "application/json".parse()?);
let response = client.send(http).await?;
let status = response.status;
if !status.is_success() {
    let body = response.bytes().await?;
    return Err(format!("Gateway returned {status} ({} bytes)", body.len()).into());
}
let reply = response.json().await?;
let id = reply["id"].as_str().ok_or("missing completion ID")?;
client.verify_response(id).await?;
println!("{}", reply["choices"][0]["message"]["content"]);
```

For streaming, set `request["stream"] = json!(true)` on a mutable JSON
request before building the POST. Read `response.body` through the end,
parse the SSE records and verify the ID. HTTP chunks can split or combine
events. Let the SDK retain the original signed bytes, including ciphertext
when using E2EE. Re-encoding decoded JSON can change those bytes.
[HTTP and streaming example](../../examples/example-rs/src/bin/chat-http.rs) · [Accepted requests](api-reference.md#native-http)

## Encryption and TLS binding

- **E2EE** encrypts the payload to a model key. Enable `e2ee: true`
  for Chat or Embeddings. Standalone E2EE requires a trusted `model_key`
  and fails before sending if it is missing. Chat also supports field
  encryption with `E2eeVersion::V3`. The default v4 encrypts the full payload. Routing
  information such as the model ID remains visible to the Gateway.
- **Ephemeral keys** use `model_key_mode: Some(ModelKeyMode::Ephemeral)`
  with E2EE v4 Chat. The client can skip failed replicas if a verified one
  remains. It selects a verified replica at random and requires a model
  signature. If the service rejects the key, the next attempt uses another
  verified key or refreshes the reports. An ordinary rate limit keeps the
  same key. A server response with `x-should-retry: false` prevents replay
  even if the client retires the key for the next call. Standalone retries
  keep the supplied key. If a standalone call
  returns `ApiError::StaleModelKey` (HTTP 409), run a new deployment check
  to select a replacement.
- **OHTTP** encapsulates the inference exchange to the Gateway. Set
  `ohttp: true` and use Ed25519 on the client or in `VerifyDeploymentOptions`.
  For standalone inference, pass the verified `ohttp_key_config` to
  `create_ohttp_client` and set `options.ohttp_client`. Evidence, model and
  signature lookups use the Gateway connection outside the OHTTP exchange.
  Responses and Messages support OHTTP with E2EE off. System One requires
  both options off.
- **TLS binding** is enabled by default for client and standalone deployment checks.
  Standalone calls use the HTTP client you supply. A proxy that terminates
  TLS presents its own public key. Setting `gateway_verification.include_spki_fingerprint`
  to `false` allows an unbound connection. In that case your application must
  trust the intervening transport with credentials and any plaintext it sees.

## ML-DSA and X-Wing

Choose `SigningAlgo::MlDsa65` or `SigningAlgo::MlDsa87` for a supported
model. Plaintext requests verify only the Gateway. They reject a required
model policy or Golden Measurements. With `e2ee: true`, the client selects
an ephemeral X-Wing encryption key paired with the ML-DSA signing key.

```rust
let client = InferenceClient::with_options(InferenceClientOptions {
    api_key: Some(api_key.clone()),
    signing_algo: SigningAlgo::MlDsa65,
    e2ee: true,
    ..Default::default()
})?;
let reply = client.create_chat_completion(request.clone()).await?;
client.verify_response(reply["id"].as_str().ok_or("missing ID")?).await?;
```

For standalone encryption, select the key mode during deployment
verification. The request takes its algorithm and mode from `model_key`.

```rust
let deployment = verify_deployment(model, VerifyDeploymentOptions {
    signing_algo: SigningAlgo::MlDsa65,
    model_key_mode: Some(ModelKeyMode::Ephemeral),
    ..Default::default()
}).await?;
let GatewayTlsBinding::Attested { spki_fingerprint } = &deployment.gateway.tls_binding else {
    return Err("missing Gateway TLS binding".into());
};
let mut connection = CloudApiOptions::new(api_key);
connection.http_client = Some(create_pinned_tls_client(std::slice::from_ref(spki_fingerprint))?);
let receipt = ResponseReceipt::new();
let reply = create_chat_completion(request, ChatCompletionOptions {
    connection: connection.clone(),
    e2ee: true,
    model_key: deployment.model_key,
    receipt: Some(&receipt),
    ..Default::default()
}).await?;
verify_response(&receipt, VerifyResponseOptions {
    signature: SignatureSource::Online(&connection),
    gateway: &deployment.gateway,
    models: &deployment.models,
}).await?;
```

The client checks Golden Measurements on the selected model when enabled.
If the service rejects the key, the call ends. The next call selects another
verified pair or refreshes the evidence and repeats the Golden check.
With TLS pinning disabled, encrypted ML-DSA verifies the Gateway on every
attempt while model evidence keeps its original expiry. A pin mismatch
fails the current call and invalidates the cached connection.

For encrypted ML-DSA, online receipt verification makes at most three
signature requests per check. It never resends inference. For manual
verification, retain `prepared.response_context()` before consuming the
response. Pass `(&signature, path, &nonce)` to `verify_model_response`.
For plaintext ML-DSA, pass `(&signature, id)` to `verify_gateway_response`.
[Supported endpoints and ID sources](api-reference.md#ml-dsa-65-and-ml-dsa-87)

## Deployment policies

The default Intel policy accepts `UpToDate`, `OutOfDate` and
`TdRelaunchAdvised`. On Intel, `tcb_status` and `advisory_ids` reflect the
verifier's verdict. On AMD SEV-SNP, `UpToDate` and an empty advisory list
are compatibility values. The built-in SNP verifier checks a minimum
firmware baseline. A custom SNP verifier must enforce its own baseline.

GPU evidence is verified whenever present. This policy requires it for
every model report and accepts only `UpToDate` on Intel.

```rust
let mut options = InferenceClientOptions::default();
options.model_verification.policy = Some(ModelVerificationPolicy {
    accepted_tcb_statuses: Some(vec![TcbStatus::UpToDate]),
    gpu_evidence: GpuEvidenceRequirement::Required,
    ..Default::default()
});
let strict = InferenceClient::with_options(options)?;
strict.verify_deployment(model).await?;
```

For application-specific checks, implement `GatewayDeploymentPolicy` for
the Gateway or `DeploymentPolicy` for the model. Assign an `Arc` to the
respective policy's `deployment` field. Both see a `&MeasuredDeployment`.
The model callback also receives the requested model ID. Return a
`VerificationError` to reject a deployment. Single-report verification
lets you inspect the measured deployment directly.

## Golden Measurements

Enable [Golden Measurements](../../GOLDEN_MEASUREMENTS.md) to compare the
Gateway and every verified model report with the signed catalog before
each client inference attempt, including cache hits. For standalone calls,
configure `VerifyDeploymentOptions.golden_measurements` for the explicit
deployment check.

```rust
let checked = InferenceClient::with_options(InferenceClientOptions {
    golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
    ..Default::default()
})?;
let report = checked.verify_deployment(model).await?;
let summary = report.golden_measurements.as_ref().ok_or("missing Golden result")?;
println!("Catalog {} checked {} models", summary.digest, summary.models.len());

let fresh = checked.verify_deployment_with_options(
    model, VerifyOptions { force_refresh: true },
).await?;
println!("Refreshed at {}", fresh.verified_at);
```

`force_refresh: true` refreshes this model's reports and the online catalog.
For reports you already verified, call
`verify_golden_measurements(&gateway, &models, None).await?` to use the
production catalog.

## Cache lifetime

`client.clone()` and `client.with_max_retries(n)` share sessions and receipts.
Separate clients and standalone deployment checks can share verifier caches
by using the same `Arc`. [Cache example](../../examples/example-rs/src/bin/cache-reuse.rs)

| State | Owner and retention |
| --- | --- |
| Deployment | One session per client and model ID for one hour. `attestation_cache_ttl: Duration::ZERO` disables reuse across calls |
| Hardware | Each built-in verifier caches verified materials for up to 30 seconds, with up to 64 entries. NVIDIA reuses signing keys and requests a new verdict for each check |
| Golden | One hour for the online catalog by default. A fresh catalog gets a new Compose cache. A fixed catalog uses only its supplied files |
| Client receipts | One hour from body completion. `response_cache_ttl: Duration::ZERO` disables retention. `client.clear_response_cache().await` invalidates existing IDs and prevents late responses from restoring them |
| Standalone receipt | Held by the caller for one request |

Client receipts replace the retained bytes with the final verification
result. Standalone receipts keep the request and response bytes, ID and
routing details until dropped. They hold no connection, credentials or
attestation reports. Each online check fetches a fresh signature. Offline
checks can reuse the same signature with different evidence and never fall
back to a network request if verification fails.

## Manual verification

Use these lower-level steps if your application owns the transport.

1. Fetch and verify the Gateway report with its original client binding.
   Require `GatewayTlsBinding::Attested` and pin the verified fingerprint
   with `create_pinned_tls_client` before sending credentials.
2. Set `CloudApiOptions.http_client` to the pinned client. Fetch the model
   reports and verify each with the matching model binding. Apply your
   deployment policy and any Golden checks before selecting a model key.
3. For E2EE, pass the verified key to `prepare_e2ee_chat_request` for Chat
   or `prepare_e2ee_v4_request` for Embeddings. Keep the exact encrypted
   request and response bodies before decryption.
4. Call `fetch_completion_signature` with the response ID and the signing
   algorithm used for the request. Check a Gateway signature with
   `verify_gateway_response`. For a model signature, call
   `verify_model_response` with the report that supplied the selected key.
   Use `find_model_attestations_for_signature` to list all matching reports.

### Configure attestation service URLs

The Gateway and Compose Manager use Intel TDX. Model reports can contain
Intel TDX or AMD SEV-SNP evidence and optional NVIDIA GPU evidence.
For SEV-SNP, inspect `snp_launch_measurement` in the runtime measurements.
The OS image hash is unset. Golden Measurements rejects SEV-SNP deployments
that use Compose Manager.

| Evidence | Built-in verifier and source | Client configuration |
| --- | --- | --- |
| Intel TDX | `DefaultIntelCpuVerifier::new(pccs_url)` with a base URL | `gateway_verification.cpu.intel` and `model_verification.cpu.intel` |
| AMD SEV-SNP | `DefaultAmdCpuVerifier::new(kds_url)` with a base URL | `model_verification.cpu.amd` |
| NVIDIA | `DefaultNvidiaGpuVerifier::new(nras_url).with_jwks_url(jwks_url)` with complete URLs | `model_verification.gpu.nvidia` |

Use `Arc` for client configuration or references in `GatewayAttestationVerifiers`
and `ModelAttestationVerifiers` for individual checks. For offline preparation,
set the URLs on `HardwareSources`. Use a trusted source for NVIDIA signing
keys.

### Verify evidence offline

First collect the report, its original binding and hardware materials
online. Downloading collateral alone does not authenticate the deployment.

```rust
let cloud = CloudApiOptions::default();
let fetched = fetch_gateway_attestation(
    &cloud, GatewayAttestationFetchOptions::default(),
).await?;
let collateral = fetch_gateway_collateral(
    &fetched.attestation, &fetched.client_binding, &HardwareSources::default(),
).await?;

// Replay this part offline with the original challenge and observed TLS key.
let gateway = verify_gateway_attestation(
    &fetched.attestation,
    &fetched.client_binding,
    GatewayAttestationOptions::offline(&collateral),
    GatewayAttestationVerifiers::default(),
).await?;
println!("{:?}", gateway.tls_binding);
```

Use `fetch_model_collateral` for each model report and
`ModelAttestationOptions::offline(&collateral)` with `verify_model_attestation`.
Fixed materials and custom hardware verifiers are mutually exclusive. No
missing material is downloaded during replay.

- Intel materials include PCS bodies and issuer-chain headers. AMD requires
  the CRL and, for reports without certificates, the VCEK and signing chain.
- Keep the exact NVIDIA request with its signed verdict. Verify it using
  independently trusted public keys. An untrusted archive cannot establish
  its own signing keys.
- A model report can include separate Compose Manager evidence. Without
  its collateral, the offline check leaves `deployment.compose_manager`
  empty. Require a verified Manager explicitly if your policy depends on it.

The [offline example](../../examples/example-rs/src/bin/verify-offline.rs)
uses the verified reports to select Compose files from the authenticated
catalog. Fetching checks the file digests. Use the returned catalog directly
to check the deployments offline.

```rust
let source = GoldenMeasurementsSource::default();
let catalog = fetch_golden_measurements_catalog(&gateway, &models, &source).await?;
let result = verify_golden_measurements(&gateway, &models, Some(&catalog)).await?;
```

To transfer the signed bytes and Compose files to another verifier, export
the materials. Rebuild the catalog at the destination and verify the reports.

```rust
let bytes = serde_json::to_vec(&catalog.export_materials())?;

// On the receiving side, authenticate the catalog again.
let files: GoldenMeasurementsMaterials = serde_json::from_slice(&bytes)?;
let catalog = GoldenMeasurementsCatalog::from_signed(
    &files.catalog_json, &files.signature_bundle, files.compose_files,
)?;
let result = verify_golden_measurements(&gateway, &models, Some(&catalog)).await?;
```

For another publisher, use `from_signed_with_identity` with an independently
trusted identity. Verification uses the current time. A saved catalog cannot
include later revocations.

## Signature lookup access and retries

A bearer credential must have access to the completion's workspace. An HTTP
404 can mean a pending, unknown or inaccessible signature. For a transient
lookup failure or `api.completion_signature_unavailable`, retry verification
of the same ID or receipt. Resending the prompt creates another inference.

Encrypted ML-DSA receipts have a separate budget of up to three signature
lookups per verification. A rejected ML-DSA key ends the current call.

`max_retries` defaults to zero extra attempts per Cloud request. To change
only inference attempts, use `client.with_max_retries(n)` or set
`options.request.max_retries` for a standalone call. A retry after a network
failure can duplicate a request the service already accepted.

- Cloud requests can retry transient network failures, HTTP 408, 409, 429
  and 5xx. Queries also retry 425 and signature queries can retry 404.
  `x-should-retry` can override the status decision. The SDK honors
  `retry-after-ms` or `Retry-After` up to 120 seconds.
- Successful inference headers end automatic inference retries. A partial
  stream, decryption failure or invalid signature cannot restart inference.
- Hardware and Golden downloads allow two extra attempts per resource
  within 30 seconds, including waits and reads. A failed signature or
  digest check never triggers a download retry.

## Handle errors

Use `code()` for stable error handling and `root_error()` to match the
underlying `InferenceError::Api` or `InferenceError::Verification`.
When model or Golden verification fails, `partial_result()` can expose
authenticated reports for diagnostics. The deployment remains blocked.

```rust
if let Err(error) = verify_deployment(model, VerifyDeploymentOptions::default()).await {
    eprintln!("Deployment check failed: {}", error.code());
    if let Some(partial) = error.partial_result() {
        eprintln!("Model reports verified so far: {}", partial.models.len());
    }
    if let InferenceError::Api(ApiError::HttpStatus { status, .. }) = error.root_error() {
        eprintln!("HTTP status: {status}");
    }
    return Err(error.into());
}
```
