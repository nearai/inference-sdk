# Rust SDK API reference

Import from `nearai_inference_sdk`. Use `InferenceClient` to reuse verified
deployments and retain receipts by ID. Use [standalone functions](#standalone-inference)
to control when verification runs.

| Client method | Standalone function | Success value after `.await` |
| --- | --- | --- |
| `client.verify_deployment` | `verify_deployment` | `AttestationVerificationResult` |
| `client.create_chat_completion` | `create_chat_completion` | `ChatCompletion` |
| `client.create_chat_completion_stream` | `create_chat_completion_stream` | `ChatCompletionsStream` |
| `client.create_embedding` | `create_embedding` | `CreateEmbeddingResponse` |
| `client.generate_image` | `generate_image` | `ImagesResponse` |
| `client.create_response` | `create_response` | `Response` |
| `client.create_response_stream` | `create_response_stream` | `ResponsesStream` |
| `client.create_message` | `create_message` | `Message` |
| `client.create_message_stream` | `create_message_stream` | `MessagesStream` |
| `client.system_one` | `system_one` | `SystemOneDecision` |
| `client.verify_response` | `verify_response` | `VerifiedCompletionResult` |
| `client.send` | — | `InferenceResponse` |

[Quickstart](../README.md) · [Verification guide](verification-guide.md) · [Runnable examples](../../examples/example-rs/README.md) · [Migration](#migration)

## Client setup

| Call | Behavior |
| --- | --- |
| `InferenceClient::new(api_key)` | Create a client from a `String` or `Option<String>`. Use `None` for public checks |
| `InferenceClient::with_options(options)` | Create a client from `InferenceClientOptions` |
| `client.base_url()` | Return the normalized API root as `&str` |
| `client.clone()` | Share the deployment and receipt caches |
| `client.with_request_options(request)` | Return a shared handle with new inference request settings |
| `client.with_max_retries(n)` | Override extra inference attempts on a shared handle |
| `client.clear_response_cache().await` | Forget receipt IDs on all handles sharing this client |

`RequestOptions` sets `headers`, per-attempt `timeout: Option<Duration>`
and `max_retries: Option<u32>` for inference on the new handle.

## Standalone inference

Pass the client method's input followed by the endpoint's options. Standalone
calls send directly to the Gateway. They do no attestation, model lookup or
Golden Measurements check. Use `InferenceClient` for automatic verification.

```rust
use nearai_inference_sdk::{create_chat_completion, ChatCompletionOptions};
use serde_json::json;

let request = json!({
    "model": model,
    "messages": [{"role": "user", "content": "Hello!"}]
});
let reply = create_chat_completion(request, ChatCompletionOptions::new(api_key)).await?;
```

| Endpoint | Options | Additional fields |
| --- | --- | --- |
| Chat Completions | `ChatCompletionOptions` | `signing_algo`, `model_key`, `e2ee`, `e2ee_version`, `model_key_mode`, `ohttp_client` |
| Embeddings | `EmbeddingOptions` | `signing_algo`, `model_key`, `e2ee` (v4 only), `ohttp_client` |
| Image generation | `ImageGenerationOptions` | `signing_algo`, `model_key`, `e2ee` (v4 only), `ohttp_client` |
| Responses | `ResponseOptions` | `signing_algo`, `model_key`, `ohttp_client` |
| Messages | `MessageOptions` | `signing_algo`, `ohttp_client` |
| System One | `SystemOneOptions` | `model_key` |

Each options type provides `new(api_key)`, `with_receipt(&receipt)` and
the following fields.

| Field | Behavior |
| --- | --- |
| `connection` | `CloudApiOptions` with `api_key`, `base_url`, `headers`, `max_retries` and optional `http_client`. Use `create_pinned_tls_client` for explicit TLS pinning |
| `request` | `RequestOptions` with extra headers, timeout and retry override for inference |
| `receipt` | Optional `&ResponseReceipt`. Use `options.with_receipt(&receipt)` with a fresh receipt for each call you plan to verify |

For Ed25519 or ECDSA, pass a verified `ModelKey` as `model_key: Some(key)` to pin routing across
retries, even with encryption off. Omit the pin for Gateway-only deployments.
E2EE requires a trusted key and `e2ee: true`.
[Routing and signatures by endpoint](../../ARCHITECTURE.md#routing-and-signatures)

For OHTTP, supply an `ohttp_client` built with `create_ohttp_client`.
It takes precedence over `connection.http_client` for inference.

For explicit checks, call `verify_deployment` once and supply its selected
`model_key` and the transport you build from its Gateway evidence.
Use a fresh receipt for each request. Call `verify_response` after reading
the full response or stream.

```rust
let verified = verify_response(&receipt, VerifyResponseOptions {
    signature: SignatureSource::Online(&cloud),
    gateway: &deployment.gateway,
    models: &deployment.models,
}).await?;
```

Pass `models: &[]` to accept only Gateway signatures where the endpoint
permits them.

`receipt.id()` returns `Result<&str, ApiError>`. It returns
`ApiError::CompletionNotFound` until a response ID is recorded.
For streams the ID can appear before the full response is ready.

[Standalone JSON and streaming example](../../examples/example-rs/src/bin/chat-completions-standalone.rs)

## Inference endpoints

Chat, Embeddings, image generation, Responses and Messages use SDK aliases for
`serde_json::Value`. Pass an object with `model` and the endpoint inputs.
A non-streaming method rejects `"stream": true`. A stream method sets it for you.

| Endpoint | Input |
| --- | --- |
| [Chat Completions](../../examples/example-rs/src/bin/chat-completions.rs) | `CreateChatCompletionParams` with `messages` |
| [Embeddings](../../examples/example-rs/src/bin/embeddings.rs) | `CreateEmbeddingParams` with `input` |
| [Image generation](../../examples/example-rs/src/bin/image-generation.rs) | `GenerateImageParams` with `prompt` |
| [Responses](../../examples/example-rs/src/bin/responses.rs) | `CreateResponseParams` with `input` |
| [Messages](../../examples/example-rs/src/bin/messages.rs) | `CreateMessageParams` with `messages` and `max_tokens` |
| [System One](../../examples/example-rs/src/bin/systemone.rs) | `&SystemOneParams` |

The streams yield `ChatCompletionChunk`, `ResponseStreamEvent` or
`RawMessageStreamEvent` wrapped in `Result<_, InferenceError>`. Consume
them with `futures_util::StreamExt` or `TryStreamExt`.
[Stream completion rules](verification-guide.md#streaming)

### Ed25519 and ECDSA

OHTTP is available only with Ed25519.

| Endpoint | Receipt ID | Accepted signer | Model E2EE | OHTTP |
| --- | --- | --- | --- | --- |
| Chat | `id` on the reply or a chunk | Gateway or selected model. Ephemeral keys require the model | Full payload or field encryption | Yes |
| Embeddings | `id` | Gateway or selected model | Full payload with the default model key | Yes |
| Image generation | `id` | Gateway or selected model | Full payload with the default model key | Yes |
| Responses | `id` or an event's `response.id` | Gateway | No | Yes |
| Messages | `id` or `message_start.message.id` | Gateway | No | Yes |
| System One | `decision_id` from `X-Generation-Id` | Gateway or selected model | No | No |

For a pinned standalone request, a model signature must match a verified
report with the pinned key, algorithm and key mode. Without a pin, supply
a verified report matching the model signer. Embeddings return float or
base64 vectors. Embedding and image generation results include the receipt
ID in `result["id"]` for every signing algorithm.

### ML-DSA-65 and ML-DSA-87

Select `SigningAlgo::MlDsa65` or `SigningAlgo::MlDsa87` explicitly. The client
uses the chosen algorithm for the entire exchange. Both profiles exclude
OHTTP, E2EE v3 and System One. [Client and standalone examples](verification-guide.md#ml-dsa-and-x-wing)

| Mode | Endpoint | Receipt ID | Required signer |
| --- | --- | --- | --- |
| Plaintext | Chat, Text Completions, Responses, Messages | Reply or stream ID | Gateway |
| Plaintext | Embeddings, image generation | `Inference-Id` response header | Gateway |
| E2EE v4 | Chat, Embeddings, image generation | Decrypted reply or stream ID | Selected model |

For plaintext standalone calls, set `signing_algo: Some(SigningAlgo::MlDsa65)`
or `Some(SigningAlgo::MlDsa87)`. For encrypted calls, pass the selected
`model_key` and `e2ee: true`. The key carries the algorithm, scope, signing
public key and `xwing: Some(XWingKey { model, public_key })`. The route
uses `VerifiedModelAttestation.model_key_id`, which binds the model and both
public keys. Classical keys use `xwing: None`.

### System One

`SystemOneParams` contains `model`, `state`, named `questions` and optional
image `assets`. Each `SystemOneDecisionQuestion` is a `Noul`, `Choice`,
`Score` or `Box` with instructions. The typed call checks that each question
has an answer of the requested type. Read `answers` and `usage` on the
decision. `client.system_one_with_headers(&request, headers)` supplies extra
headers for one request. [Request and answer types](../src/inference/systemone/types.rs)

## Native HTTP

Pass a buffered `reqwest::Request` to `client.send(request).await?`.
Use POST to `chat/completions`, `embeddings`, `images/generations`,
`responses`, `messages` or `systemone` under `client.base_url()`.
ML-DSA also accepts `completions`. Omit the query string for ML-DSA.

Set credentials on the client. Include `model` in the JSON body and set
`"stream": true` for streaming. System One also accepts TypeSafe multipart
requests with a JSON `request` part and referenced PNG or JPEG files.
The SDK converts them to JSON with inline assets.

`InferenceResponse` preserves `status`, `headers` and `body: ByteStream`,
including for HTTP errors. Read chunks of `Result<bytes::Bytes, InferenceError>`,
or use `bytes().await?` for `Vec<u8>` or `json().await?` for `Value`.

[HTTP example and receipt handling](verification-guide.md#native-http)

## Client options

Set the fields you need on `InferenceClientOptions` and use
`..Default::default()` for the others.

| Field | Behavior |
| --- | --- |
| `api_key`, `headers` | Bearer credential and extra Cloud headers. The key takes precedence over `Authorization` |
| `base_url` | Defaults to `https://cloud-api.near.ai/v1` |
| `max_retries` | Extra attempts per Cloud API request, including inference. Defaults to zero |
| `signing_algo` | `SigningAlgo::Ed25519` by default. Also accepts `Ecdsa`, `MlDsa65` and `MlDsa87` |
| `e2ee`, `e2ee_version` | Off by default. When enabled, `E2eeVersion::V4` encrypts the payload. Chat also supports `E2eeVersion::V3` field encryption |
| `model_key_mode` | `None` by default. `Some(ModelKeyMode::Ephemeral)` selects a process key for classical E2EE v4 Chat. Encrypted ML-DSA selects ephemeral keys automatically |
| `ohttp` | Off by default. Requires Ed25519 and a supported endpoint |
| `gateway_verification` | `GatewayVerificationOptions` with `include_spki_fingerprint` enabled, optional `policy` and `cpu` overrides |
| `model_verification` | `ModelVerificationOptions` with optional `policy`, `cpu.intel`, `cpu.amd` and `gpu.nvidia` overrides |
| `golden_measurements` | Optional `Arc<dyn GoldenMeasurementsVerifier>`. Requires verified model evidence |

The client cache settings `attestation_cache_ttl` and `response_cache_ttl`
each default to one hour. Use `Duration::ZERO` to
disable the corresponding reuse or retention.
[Cache ownership](verification-guide.md#cache-lifetime) · [Policies](verification-guide.md#deployment-policies)

## Deployments and receipts

| Operation | Client | Standalone |
| --- | --- | --- |
| Inspect a deployment | `client.verify_deployment(model)` | `verify_deployment(model, VerifyDeploymentOptions::default())` |
| Refresh a deployment | `client.verify_deployment_with_options(model, VerifyOptions { force_refresh: true })` | Set `force_refresh: true` in `VerifyDeploymentOptions` |
| Verify signed bytes | `client.verify_response(id)` | `verify_response(&receipt, options)` with `VerifyResponseOptions` |

`VerifyDeploymentOptions` accepts `base_url`, optional `api_key`, `headers`, `max_retries`,
`signing_algo`, `ohttp`, `gateway_verification`, `model_verification`,
`golden_measurements`, `model_key_mode` and `force_refresh`. Public checks
need no API key. Set `model_key_mode: Some(ModelKeyMode::Ephemeral)` to require
a verified process key. The selected `ModelKey` retains `key_mode` for
standalone inference and low-level preparation. Pass it with `e2ee: true`
to encrypt. A manually constructed key with `key_mode: None` can take an
explicit mode from the request. Conflicting modes fail before sending.
When constructing a classical key by hand, set `xwing: None`.

`AttestationVerificationResult` includes `gateway`, `models`, `verified_at`
in Unix milliseconds and optional `golden_measurements`. It also returns
`model_key: Option<ModelKey>` for the selected model and
`ohttp_key_config: Option<Vec<u8>>` when OHTTP is enabled. Each verified
attestation includes its decoded `report` and authenticated `evidence`.

`VerifiedCompletionResult` includes `id`, `signature` and `signature_kind()`.
For `CompletionSignatureKind::Gateway`, `attestation` contains
`VerifiedCompletionAttestation::Gateway`. For `ProviderTee`,
`attestations` lists verified reports matching the signer and any standalone
model key pin.
[Receipt lifecycle](verification-guide.md#verify-a-response)

`SignatureSource::Online(&cloud)` fetches the signature on each call using
the Gateway signing algorithm. For [offline verification](../../examples/example-rs/src/bin/verify-offline.rs),
pass a saved signature or fetch it separately.

```rust
let signature = fetch_completion_signature(&cloud, CompletionSignatureQuery {
    completion_id: receipt.id()?,
    signing_algo: Some(deployment.gateway.evidence.signer.signing_algo),
}).await?;
verify_response(&receipt, VerifyResponseOptions {
    signature: SignatureSource::Offline(&signature),
    gateway: &deployment.gateway,
    models: &deployment.models,
}).await?;
```

## Manual verification

`CloudApiOptions` supplies `api_key`, `base_url`, `headers`, `max_retries` and
an optional `http_client: Option<reqwest::Client>` for standalone calls.
Use the defaults for public queries. A custom client must disable redirects,
avoid default credentials and expose peer information with `tls_info(true)`
for TLS-bound Gateway evidence. The Gateway report request omits the API
key and removes `Authorization`, `api-key` and `x-api-key` from supplied headers.

| Task | Call |
| --- | --- |
| Fetch Gateway evidence | `fetch_gateway_attestation(&cloud, GatewayAttestationFetchOptions::default())` |
| Fetch model evidence | `fetch_model_attestations(&cloud, ModelAttestationFetchOptions::new(model))` |
| Gather hardware materials | `fetch_gateway_collateral(&report, &binding, &sources)` or `fetch_model_collateral(&report, &binding, &sources)` |
| Authenticate evidence | `verify_gateway_attestation(&report, &binding, options, verifiers)` or `verify_model_attestation(&report, &binding, options, verifiers)` |
| Fetch a fixed Golden catalog | `fetch_golden_measurements_catalog(&gateway, &models, &source)` |
| Check a signed catalog | `verify_golden_measurements(&gateway, &models, Some(&catalog))` |
| Fetch a signature | `fetch_completion_signature(&cloud, CompletionSignatureQuery::new(id))` |
| Match model reports | `find_model_attestations_for_signature(&models, &signature)` |
| Verify exact bytes | `verify_gateway_response(&request, &response, &signature, &gateway)` or `verify_model_response(&request, &response, &signature, &selected)` |

Use the same `signing_algo` for reports and signatures. Model report queries also
accept `signing_address` and `key_mode`. Verify each report with the original
`client_binding`.

| Report | Options | Policy | Verifiers |
| --- | --- | --- | --- |
| Gateway | `GatewayAttestationOptions` | `GatewayAttestationPolicy` | `GatewayAttestationVerifiers` |
| Model | `ModelAttestationOptions` | `ModelAttestationPolicy` | `ModelAttestationVerifiers` |

Use the options type's `default()` for online checks or `offline(&collateral)`
for fixed materials. Apply the policy with `with_policy(&policy)`.

For custom downloads, `parse_model_collateral_params(&report)` reads CPU
and optional Compose Manager lookup parameters. Use
`parse_model_cpu_collateral_params(&report)` for the CPU alone.
These parsers read unverified evidence locally. For individual Intel quotes,
`model_intel_quote(&report)` extracts the quote, `parse_intel_collateral_params(&quote)`
reads its FMSPC and CA, and `verify_tdx_quote(pccs_url, &quote).await?`
verifies it.

[Hardware sources](verification-guide.md#configure-attestation-service-urls) · [Offline checks](verification-guide.md#verify-evidence-offline)

### Golden Measurements

`verify_golden_measurements(&gateway, &models, None)` checks the production
catalog. Supply at least one verified model. Pass `Some(&verifier)` to share
a cache. For a fresh catalog, call `verify_golden_measurements_with_options`
with `GoldenVerificationOptions::refresh()` as the fourth argument.

Use `DefaultGoldenMeasurementsVerifier::from_url(url, ttl)?` for a mirror
or `from_url_with_identity(url, ttl, identity)?` for another publisher.
`GoldenMeasurementsCatalog::from_signed` and `from_signed_with_identity`
create fixed verifiers from signed bytes and Compose files.

Custom verifiers implement `GoldenMeasurementsVerifier::verify`. Wrappers
should also forward `verify_with_options` to preserve `force_refresh()`
and `is_retry()`.

`fetch_golden_measurements_catalog(&gateway, &models, &source).await?` authenticates
a `GoldenMeasurementsCatalog` and downloads the required Compose files.
Pass `Some(&catalog)` to `verify_golden_measurements` to check the deployments
offline. `GoldenMeasurementsSource` accepts optional `url` and
`certificate_identity` values.

`catalog.export_materials()` returns an owned `GoldenMeasurementsMaterials`
with the original `catalog_json`, `signature_bundle` and `compose_files`.
[Export and replay the materials](verification-guide.md#verify-evidence-offline)

## Encryption and transport

- `create_pinned_tls_client(&fingerprints)` pins HTTPS to verified Gateway TLS keys.
- `prepare_e2ee_chat_request(request, &key)` prepares a Chat request.
  Use `prepare_e2ee_chat_request_with_version` or
  `prepare_e2ee_chat_request_with_key_mode` for explicit choices.
- `prepare_e2ee_v4_request(request, &key, endpoint_path)` encrypts the full JSON
  payload for a supported path. Pass `None` to use the request URL's path.
  `prepare_e2ee_v4_request_with_key_mode` accepts an explicit mode for manual keys.
- `verify_ohttp_key_config(&attestation, &signer)` authenticates Gateway key
  configuration for `create_ohttp_client`.

The E2EE helpers take a `ModelKey` and return a `PreparedE2eeRequest` with
an encrypted `request` and matching `decrypt_json` and `decrypt_sse` methods.
`E2eeModelKey` and `PreparedE2eeChatRequest` are deprecated aliases for
`ModelKey` and `PreparedE2eeRequest`, respectively.

## Errors

Inference and Golden catalog downloads use `InferenceError`. Standalone
Cloud queries use `ApiError` and evidence checks use `VerificationError`.
Use `code()` and `retryable()` for decisions. The `retryable` field on
`ApiError::HttpStatus` describes the response, even when the retry budget
is exhausted.

On `InferenceError::DeploymentVerification`, `partial_result()` returns the reports that
passed before the failure. Use `root_error()` to match the underlying
error. If a deployment policy rejects a report, `VerificationError::DeploymentRejected`
preserves the callback error in `source`. See [Error handling](verification-guide.md#handle-errors).

## Migration

For decoded responses, replace the 0.6.0 request builders and `send` with a
single client call.

| 0.6.0 builder | JSON | Streaming |
| --- | --- | --- |
| `chat_request` | `create_chat_completion` | `create_chat_completion_stream` |
| `embedding_request` | `create_embedding` | — |
| `image_generation_request` | `generate_image` | — |
| `response_request` | `create_response` | `create_response_stream` |
| `message_request` | `create_message` | `create_message_stream` |

For [native HTTP](verification-guide.md#native-http), build a `reqwest::Request`
and pass it to `client.send`. Embeddings and image generation now require
a receipt ID. Pass the ID in `result["id"]` to `client.verify_response`.

- Replace `client.verify(model).await` with `client.verify_deployment(model).await`.
  For individual lookups, use the [standalone functions](#manual-verification)
  with `CloudApiOptions` in place of `AttestationClient`.
- For Gateway checks, replace `AttestationPolicy` with `GatewayAttestationPolicy`
  and `AttestationVerifiers` with `GatewayAttestationVerifiers`.
- Convert an existing Gateway or model policy with `Some(policy.into())`.
  Move deployment checks to `gateway_verification.policy.deployment` or
  `model_verification.policy.deployment`. The [model callback](verification-guide.md#deployment-policies)
  receives the requested model ID and the measured deployment.
- Handle `InferenceError::DeploymentVerification` in exhaustive matches.
  Use `partial_result()` for evidence already verified and `root_error()`
  for the underlying error. Deployment policy failures now return
  `VerificationError::DeploymentRejected`. Match `ApiError::HttpStatus { status, .. }`
  if you only need the status, or read `retryable` for the retry decision.
- Pass `&ModelKey` to the encryption helpers in place of `E2eeModelKeys`.
  For ML-DSA, the key includes `xwing: Some(XWingKey { model, public_key })`.
  For a manual classical key with no declared mode, set `key_mode` and
  `xwing` to `None`. Replace `PreparedE2eeChatRequest` with `PreparedE2eeRequest`.
- The `deployment_provenance` field and `DeploymentProvenanceStatus` are gone.
  Use `evidence.deployment` for authenticated deployment measurements.
