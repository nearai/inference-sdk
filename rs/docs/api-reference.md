# Rust SDK API reference

`InferenceClient` verifies Gateway and model deployments before sending inference requests.

[Chat Completions](#chat-completions) · [Embeddings](#embeddings) · [Image generation](#image-generation) · [Responses](#responses) · [Messages](#messages) · [System One](#system-one)

## Client setup

```rust
use nearai_inference_sdk::InferenceClient;

let client = InferenceClient::new(api_key)?;
```

Use `InferenceClient::with_options` to configure the client. `base_url()` returns
the API root. Use the corresponding `create_*_stream` method for streaming.
It sets the request's `stream` field to `true`. The returned `ChatCompletionsStream`,
`ResponsesStream`, or `MessagesStream` yields one `Result<serde_json::Value, InferenceError>`
per JSON event. SSE comments, Messages pings, and `[DONE]` are skipped.

`CreateChatCompletionParams`, `CreateEmbeddingParams`, `GenerateImageParams`, `CreateResponseParams`, and
`CreateMessageParams` are aliases for `serde_json::Value`. The nonstreaming
methods return a JSON value.

## Chat Completions

`POST /v1/chat/completions`

```rust
let completion = client.create_chat_completion(body).await?;
let id = completion["id"].as_str().ok_or("missing completion ID")?;
client.verify_response(id).await?;
```

Chat supports optional E2EE to a verified model key. For streaming, call
`create_chat_completion_stream` and take the ID from a completion chunk.
[Chat example](../../examples/example-rs/src/gateway/chat_completions.rs)

## Embeddings

`POST /v1/embeddings`

Use E2EE v4 with ML-DSA-65 to verify a model receipt. Plaintext ML-DSA verifies
a Gateway receipt. Ed25519 and ECDSA receipt lookups can return HTTP 404
even when the response includes an ID.

```rust
use nearai_inference_sdk::{InferenceClientOptions, SigningAlgo};

let client = InferenceClient::with_options(InferenceClientOptions {
    api_key: Some(api_key),
    e2ee: true,
    signing_algo: SigningAlgo::MlDsa65,
    ..Default::default()
})?;

let result = client.create_embedding(serde_json::json!({
    "model": model, "input": ["hello", "world"]
})).await?;
if let Some(id) = result["id"].as_str() {
    client.verify_response(id).await?;
}
let vector = &result["data"][0]["embedding"];
```

For plaintext ML-DSA, the SDK takes `result["id"]` from the `Inference-Id`
header. Encrypted requests use the ID from the decrypted response.
For raw HTTP, pass `client.embedding_request(body)?` to `client.send`
and read plaintext ML-DSA receipt IDs from `response.headers["inference-id"]`.

[Embeddings example](../../examples/example-rs/src/gateway/embeddings.rs)

## Image generation

`POST /v1/images/generations`

Use E2EE v4 to verify a model receipt. For plaintext requests, the Gateway
can fill in omitted fields before the model signs the request. When the
signed bytes differ, verification fails with `signature.payload_mismatch`.

```rust
use nearai_inference_sdk::InferenceClientOptions;

let client = InferenceClient::with_options(InferenceClientOptions {
    api_key: Some(api_key),
    e2ee: true,
    ..Default::default()
})?;

let images = client.generate_image(serde_json::json!({
    "model": "black-forest-labs/FLUX.2-klein-4B",
    "prompt": "A small sailboat on a calm lake"
})).await?;
if let Some(id) = images["id"].as_str() {
    client.verify_response(id).await?;
}
```

Each image contains a URL or base64 data. Generation does not stream.
For plaintext ML-DSA, the SDK takes `images["id"]` from the `Inference-Id`
header. Encrypted requests use the ID from the decrypted response.
For raw HTTP, pass `client.image_generation_request(body)?` to `client.send`
and read plaintext ML-DSA receipt IDs from `response.headers["inference-id"]`.

[Image generation example](../../examples/example-rs/src/gateway/image_generation.rs)

## Responses

`POST /v1/responses`

```rust
let response = client.create_response(body).await?;
let id = response["id"].as_str().ok_or("missing response ID")?;
client.verify_response(id).await?;
```

Creates a stateless OpenAI Response with a Gateway receipt. The body takes
`model` and `input`. For streaming, use `create_response_stream`
and take `response.id` from a response lifecycle event. Keep `e2ee` off.
OHTTP is available. [Responses example](../../examples/example-rs/src/gateway/responses.rs)

## Messages

`POST /v1/messages`

```rust
let message = client.create_message(body).await?;
let id = message["id"].as_str().ok_or("missing message ID")?;
client.verify_response(id).await?;
```

Creates an Anthropic Message with a Gateway receipt. The body takes `model`,
`messages`, and `max_tokens`. For streaming, use
`create_message_stream` and take `message.id` from the `message_start` event. Keep
`e2ee` off. OHTTP is available. [Messages example](../../examples/example-rs/src/gateway/messages.rs)

## System One

`POST /v1/systemone`

```rust
use nearai_inference_sdk::{SystemOneDecisionAnswer, SystemOneParams, SystemOneDecisionQuestion};

let request = SystemOneParams {
    model, state: "I was charged twice.".into(), assets: None,
    questions: [("team".into(), SystemOneDecisionQuestion::Choice {
        instructions: "Which team should handle this?".into(),
        criteria: [("billing".into(), None), ("support".into(), None)].into(),
    })].into(),
};
let decision = client.system_one(&request).await?;
client.verify_response(&decision.decision_id).await?;
if let Some(SystemOneDecisionAnswer::Choice { choice, .. }) = decision.answers.get("team") {
    println!("{choice}");
}
```

Disable E2EE and OHTTP. Streaming is unsupported. Each named
`noul`, `choice`, `score`, or `box` question requires instructions (a string,
object or array). Use `assets` for images and `system_one_with_headers` for per-call headers.
[Request and answer types](../src/systemone.rs) · [System One example](../../examples/example-rs/src/gateway/systemone.rs)

## Client options

| `InferenceClientOptions` field | Use |
| --- | --- |
| `api_key`, `headers` | Bearer credential and additional request headers. |
| `base_url` | API root. Defaults to `https://cloud-api.near.ai/v1`. |
| `max_retries` | Extra inference attempts (default `0`). Override with `client.with_max_retries(n)`. |
| `signing_algo` | Defaults to `SigningAlgo::Ed25519`. Also accepts `SigningAlgo::Ecdsa`, `SigningAlgo::MlDsa65` and `SigningAlgo::MlDsa87`. With ML-DSA and E2EE v4, the client verifies the Gateway and model separately using the selected algorithm. The model signs the response. With plaintext ML-DSA requests, the Gateway signs the response. |
| `e2ee`, `e2ee_version` | E2EE is off by default. v4 encrypts the full payload for Chat, Embeddings, and image generation. Only Chat supports field encryption with `E2eeVersion::V3`. |
| `ohttp` | Encrypt supported HTTP exchanges to the Gateway. Defaults to `false` and requires Ed25519. |
| `attestation_cache_ttl` | How long verified deployments can be reused. Defaults to one hour. Use `Duration::ZERO` to verify each request. |
| `response_cache_ttl` | How long a completed response can be verified. Defaults to one hour. Use `Duration::ZERO` to disable retention. |
| `gateway_verification`, `model_verification` | Set attestation policies and quote, deployment, or GPU verifiers. |
| `deployment_policy` | Check the requested model and its measured deployment. Return an error to reject it. |

Gateway TLS binding is enabled by default. For a proxy that terminates TLS or
an HTTP endpoint, set `gateway_verification.include_spki_fingerprint` to `false`.
[Client option types](../src/inference.rs) · [Verification guide](./verification-guide.md)

## Deployments and receipts

**Before inference.** `client.verify(model).await?` returns `gateway`, `models`,
and `verified_at`. Models without NEAR model attestation use Gateway-only
verification by default. Model E2EE and model deployment
policies require verified model evidence.
The verified Gateway and model attestations expose their original decoded
reports in `report`.
Call `verify_with_options(model, VerifyOptions { force_refresh: true })` to
refresh the model's cached reports.

**After inference.** `client.verify_response(id).await?` verifies the signature
over the original request and response bytes. Read JSON responses before verification.
With the high-level stream methods, verify after iteration finishes, or as soon as
Messages or Responses yields its terminal JSON event. On the wire, Chat ends with
`[DONE]`, Messages with `message_stop`, and Responses with `response.completed`,
`response.incomplete`, `response.failed`, or `[DONE]`. Chat and Responses also
accept EOF after a valid response ID. The signature covers any trailing bytes.

`VerifiedCompletionResult` exposes `id`, `signature`, and `signature_kind()`.

- `CompletionSignatureKind::ProviderTee` — `attestations` contains every verified report sharing the selected model signer. The deprecated `VerifiedCompletionAttestation::Model` variant holds the report used to select the request key.
- `CompletionSignatureKind::Gateway` — `VerifiedCompletionAttestation::Gateway` holds the verified Gateway report.

Use `client.clear_response_cache().await` to discard retained responses.

## Standalone verification

Use `AttestationClient::new(api_key)` or `AttestationClient::with_base_url` when
managing evidence and signed bytes yourself. Use the same signing algorithm
for evidence and signature lookups.

1. `fetch_model_metadata` reports attestation support. `fetch_gateway_attestation` returns `attestation` and `client_binding`. `fetch_model_attestations` returns `attestations` and `client_binding` and accepts optional algorithm and signing-address filters.
2. Pass each report and its matching `client_binding` to `verify_gateway_attestation` or `verify_model_attestation`. Verified evidence includes the signer, TCB status, and measured deployment.
3. After inference, use `fetch_completion_signature` to retrieve the receipt. For `ProviderTee`, `find_model_attestations_for_signature` selects verified reports with the same signing algorithm and address. The deprecated `find_model_attestation_for_signature` returns the first match.
4. Use `verify_model_response` or `verify_gateway_response` with the request bytes, response bytes, signature, and corresponding verified attestation. Both return `Result<(), VerificationError>`. For E2EE, supply the encrypted wire bytes.

Signature lookup requires a bearer credential with access to the completion.
The default transport rejects redirects for metadata, attestation, and signature requests.
[Manual workflow](./verification-guide.md#recommended-flow) · [Evidence and result types](../src/types.rs)

For both verification functions, pass `None` for the default policy or
`Some(policy.as_ref())` for a policy held in an `Arc`.

| Evidence | Verifier field | Built-in verifier | Custom trait |
| --- | --- | --- | --- |
| Intel TDX quote | `cpu.intel` | `DefaultIntelCpuVerifier` | `IntelCpuVerifier` |
| AMD SEV-SNP model report | `cpu.amd` | `DefaultAmdCpuVerifier` | `AmdCpuVerifier` |
| NVIDIA GPU evidence | `gpu.nvidia` | `DefaultNvidiaGpuVerifier` | `NvidiaGpuVerifier` |

[Service configuration](./verification-guide.md#configure-attestation-service-urls)
covers both borrowed standalone verifiers and shared client instances.

The deprecated verifier fields `tdx_quote` and `gpu_evidence` remain fallbacks
for their respective slots. Use `..Default::default()` in verifier and client
verification option literals to include the new fields when upgrading.
`ModelAttestationPolicy.gpu_evidence` still controls whether evidence is required.

### Verify an attestation with caller-supplied collateral

Pass the report and its matching client binding to `verify_model_attestation`
or `verify_gateway_attestation`. Use the nonce from your request and, for TLS-bound
reports, the peer SPKI fingerprint you observed.

By default, the SDK fetches the collateral it needs. To supply it yourself,
pass `AttestationOptions { policy: None, collateral: Some(&collateral) }` as the third argument with a `ModelCollateral` or `GatewayCollateral`.
When you supply collateral, verification fails if a required input is missing
or incompatible. The SDK will not fetch a replacement.
Omit `collateral` when using custom CPU or GPU verifiers. You can still use
`deployment` with caller-supplied collateral.

See the [model attestation example](../../examples/example-rs/src/gateway/verify_model_attestation.rs).

Use `verify_tdx_quote` to verify a single TDX quote.
Use `parse_model_collateral_params(&report)?` to get separate lookup parameters for the model and any Compose Manager. Use `parse_model_cpu_collateral_params(&report)?` to skip the manager quote. Both helpers read unverified evidence without making network requests.

- **Intel TDX** — For quotes with an embedded PCK chain, the helper returns the FMSPC and CA type. Keep the original PCS response bodies and issuer-chain headers. If the quote omits the chain, supply the PCK certificate separately.
- **AMD SEV-SNP** — For model reports, supply `AmdSnpCollateral` with `CpuCollateral::Amd`. Always include the CRL. Add the VCEK and signing chain only when the report lacks certificates. Use the raw response bytes from the returned AMD KDS paths.
- **NVIDIA** — Keep each NRAS request body with its signed verdict because reports can share a nonce. Supply independently trusted public keys. The SDK checks the signature, issuer, validity period, nonce and verdict. Successful verification returns `GpuEvidenceStatus::Verified` and satisfies `GpuEvidenceRequirement::Required`.
- **Compose Manager** — The report already contains the manager’s quote and action log. Use `compose_manager_attestation.intel_quote` to select its TDX collateral. Omitting `compose_manager` skips this check even when the report includes the evidence. If you require it, check `verified.evidence.deployment.compose_manager`.

## Encryption and transport

- `prepare_e2ee_chat_request` returns a `PreparedE2eeChatRequest` with an encrypted `request` and matching `decrypt_json` and `decrypt_sse` methods.
- `prepare_e2ee_v4_request` encrypts the full JSON payload for Chat, text completions, embeddings, rerank, score, and image generation.
- `verify_ohttp_key_config` authenticates the Gateway key configuration. Pass the resulting bytes to `create_ohttp_client` to create an OHTTP transport.
- `create_pinned_tls_client` creates an HTTPS client pinned to one or more verified SPKI fingerprints.

### Standalone ML-DSA receipts

Select `ml-dsa-65` or `ml-dsa-87` when fetching model evidence. The SDK
requests ephemeral keys automatically. Take both the signing public key
and the X-Wing encryption public key from the same verified model report.
Use v4 for ML-DSA. V3 supports only Ed25519 and ECDSA.

Pass a pair to `prepare_e2ee_chat_request` or `prepare_e2ee_v4_request`.
Ed25519 and ECDSA still accept a single `&E2eeModelKey`. Save the receipt
context before calling `decrypt_sse`, which consumes the prepared request.

```rust
let signing = E2eeModelKey {
    signing_algo: verified.evidence.signer.signing_algo,
    public_key: verified.signing_public_key.clone().ok_or("missing signing key")?,
};
let encryption = verified.report.encryption_public_key.as_deref().ok_or("missing encryption key")?;
let prepared = prepare_e2ee_v4_request(request, (&signing, encryption), None)?;
let (path, nonce) = prepared.response_context().ok_or("missing v4 context")?;
```

After consuming the response and fetching its signature, verify the original
encrypted bytes with that context.

```rust
verify_model_response(
    &request_body,
    &response_body,
    (&signature, path, &nonce),
    &verified,
)?;
```

## Image build provenance

`verify_deployment_image_provenance` checks the digest-pinned images in a verified
`app_compose` against the required image policies. `ImageProvenancePolicy` identifies
a build repository and workflow and can restrict the source ref or commit.

`verify_compose_manager_deployment_image_provenance` checks images from the recorded
Compose file and the Compose Manager startup image. Pass the measured `deployment`,
`image_policies`, `compose_manager_image_policy`, and options. Use `compose_file`
to select a specific file and `compose_repository` to select its repository.

For a single digest, `fetch_image_provenance` retrieves the Sigstore bundles and
`verify_image_provenance` returns the verified build identity. Use
`verify_image_provenance_with_signer_identity` or
`verify_deployment_image_provenance_with_signer_identities` to require a particular
signing workflow. Set `github_token` for GitHub or `github_api_url` for a compatible
backend with `fetch_image_provenance_with_options`. [Provenance API](../src/provenance.rs) · [Compose Manager example](./verification-guide.md#model-images-deployed-by-compose-manager)

## Errors

`InferenceError` wraps `ApiError` for request failures and `VerificationError` for
rejected evidence or signatures. Use `code()` to identify the failure and
`retryable()` to decide whether to try the operation again.
