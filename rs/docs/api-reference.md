# Rust SDK API reference

`InferenceClient` verifies Gateway and model deployments before sending inference requests.

[Chat Completions](#chat-completions) · [Responses](#responses) · [Messages](#messages) · [System One](#system-one)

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

`CreateChatCompletionParams`, `CreateResponseParams`, and `CreateMessageParams`
are aliases for `serde_json::Value`. The nonstreaming methods return a JSON value.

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
| `signing_algo` | `SigningAlgo::Ed25519` by default, or `SigningAlgo::Ecdsa`. |
| `e2ee`, `e2ee_version` | Chat E2EE is off by default. When enabled, v4 encrypts the full payload. Set `e2ee_version: E2eeVersion::V3` to use v3 field encryption. |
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
and `verified_at`. Every returned model report must verify. Models without NEAR
model attestation use Gateway-only verification. Model E2EE and model deployment
policies require verified model evidence. The verified Gateway and model
attestations expose their original decoded reports in `report`.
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

For both verification functions, pass `None` as the third argument for the default policy. An untyped `Default::default()` is now ambiguous. For a policy stored in an `Arc`, pass `Some(policy.as_ref())` to borrow the inner policy.

### Verify with your own HTTP client

Pass `collateral` to verify without SDK network requests. Missing or incompatible inputs fail locally. Omit it to keep the default lookups. Custom CPU and GPU verifiers cannot be combined with `collateral`.

For a Gateway report, call `verify_gateway_attestation(&attestation, &binding, AttestationOptions { policy, collateral: Some(&collateral) }, Default::default()).await` with `GatewayCollateral { cpu }`. Supply the nonce and, for TLS-bound reports, the peer SPKI fingerprint your client observed.

For a quote with an embedded PCK certificate chain, `parse_intel_collateral_params` reads the FMSPC and CA type needed to select Intel PCS collateral. It runs locally. Verify the quote after fetching the materials.

Call `verify_model_attestation(&attestation, &binding, AttestationOptions { policy, collateral: Some(&collateral) }, Default::default()).await` with the nonce your client sent. The function verifies the supplied evidence locally using the current time.

Set `ModelCollateral::cpu` to `CpuCollateral::Intel(collateral)`. Build the `IntelTdxCollateral` from the PCK CRL, TCB info, and QE identity responses. Each `IntelPcsResponse` takes the original body as `Vec<u8>` and headers as `BTreeMap<String, String>`. Pass the root CA CRL body as `root_ca_crl` and supply `pck_certificate` when the quote omits its certificate chain.

For NVIDIA evidence, pass `Some(GpuCollateral::Nvidia { request_payload, attestation_jwt, trusted_jwks })` in `gpu`. Use the overall token in the first NRAS response entry and the JSON from an independently trusted NVIDIA key source. Supply the manager's CPU materials in `compose_manager` to verify its report. Omitting them leaves `verified.evidence.deployment.compose_manager` unset.

Pair each NRAS response with the exact request body in `request_payload`. The SDK checks that body against the report. A successful local GPU check returns `GpuEvidenceStatus::NonceOnly` because the signed verdict authenticates the nonce but does not identify the request body.

For a runnable example, see [local model attestation verification](../../examples/example-rs/src/gateway/verify_model_attestation_local.rs).

## Experimental Direct client

Pass the model endpoint to `DirectInferenceClient::new` to send Chat Completions directly.
Call `verify_response(id)` with the completion ID to verify a response.
Supply an explicit model URL with either constructor. `verify` returns the serving report and verified model reports. `verify_response` returns a `VerifiedDirectCompletionResult` with matching reports in `attestations`.
For standalone verification, use `DirectAttestationClient`, `verify_direct_model_attestations`, and `verify_direct_model_response`.
[Direct usage and examples](./verification-guide.md#experimental-direct-endpoints)

## Encryption and transport

- `prepare_e2ee_chat_request` returns a `PreparedE2eeChatRequest` with an encrypted `request` and matching `decrypt_json` and `decrypt_sse` methods.
- `prepare_e2ee_v4_request` encrypts the full JSON payload for Chat, text completions, embeddings, rerank, score, and image generation.
- `verify_ohttp_key_config` authenticates the Gateway key configuration. Pass the resulting bytes to `create_ohttp_client` to create an OHTTP transport.
- `create_pinned_tls_client` creates an HTTPS client pinned to one or more verified SPKI fingerprints.

To customize quote or GPU verification, use `DefaultTdxQuoteVerifier` or
`NrasGpuEvidenceVerifier`. Use `verify_tdx_quote` to verify a single TDX quote.
[Service configuration](./verification-guide.md#configure-attestation-service-urls)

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
