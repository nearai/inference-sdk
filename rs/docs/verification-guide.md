# Rust verification guide

Use this SDK to verify NEAR AI Cloud deployments before requesting inference,
then verify the receipt returned for a particular completion. Use `InferenceClient`
for integrated verified inference, or retain exact bytes yourself when using the
standalone verification functions.

## Integrated Chat client

The [README example](../README.md#send-and-verify-a-chat-completion) sends encrypted Chat and verifies
its response. `InferenceClient::new(api_key)` accepts a `String`, `Some(String)`,
or `None` and uses defaults; `with_options` accepts
`InferenceClientOptions` for a custom base URL, headers, encryption, policies,
and cache settings. `send` accepts Chat Completions and Gateway
[Responses creation](#responses-api).
The client owns authentication and forces `Accept-Encoding: identity` so captured
bytes match the completion receipt, including when adapting an existing request.

`verify(model)`, Chat, and System One share a per-model cache and in-flight work.
Gateway verification completes before authenticated metadata and model-report requests. Every returned
model candidate must pass; an empty set for an attestation-capable model is an
error. The model key must match the quote-authenticated signer before it is used
for encryption or routing. Receipt verification requires the selected model
signer or the verified Gateway signer, as indicated by the receipt kind.

Catalog entries with `providerType="vllm"` and `attestationSupported=true` require model evidence;
other valid catalog entries use Gateway-only verification. E2EE, an explicit
model policy, or a model deployment callback requires model evidence.

### Streaming

Create a streaming Chat request and consume `InferenceResponse.body` to EOF:

```rust,no_run
# async fn example(client: nearai_inference_sdk::InferenceClient) -> Result<(), Box<dyn std::error::Error>> {
use futures_util::StreamExt;
use serde_json::json;
let request = client.chat_request(json!({
    "model": "z-ai/glm-5.3-flash",
    "messages": [{"role": "user", "content": "Hello!"}],
    "stream": true
}))?;
let mut response = client.send(request).await?;
if !response.status.is_success() {
    return Err(format!("Chat failed: {}", response.status).into());
}
let mut sse = Vec::new();
while let Some(chunk) = response.body.next().await {
    sse.extend_from_slice(&chunk?);
}
// Parse the completion ID from an SSE data event using your application's SSE parser.
// Then call client.verify_response(&completion_id).await? before displaying buffered content.
# Ok(())
# }
```

Add `futures-util = "0.3"` to use `StreamExt`. Raw body chunks are SSE bytes,
not necessarily individual UTF-8 strings or Chat objects. The E2EE transform
preserves SSE control lines and record boundaries, including split CRLF and UTF-8.

Consume through HTTP EOF, even after SSE `[DONE]`: trailing bytes and OHTTP final
chunk authentication are part of verification. Dropping a partial stream leaves
no verifiable receipt. Content delivered before `verify_response` succeeds is
not yet signature-verified. `bytes()` and `json()` fully consume the body; use
`json()` for JSON responses. Unlike an OpenAI SDK transport adapter,
`send(reqwest::Request)` is a Rust transport API; it does not implement a trait
from a third-party OpenAI crate.

### Cache lifetime

Deployment verification and response retention both default to one hour.
To refresh one model before its session expires, call
`client.verify_with_options(model, VerifyOptions { force_refresh: true }).await?`.
Other requests can use the current session until it expires. A successful refresh
starts a new cache lifetime. A failed refresh leaves the original expiry in place.
Set `attestation_cache_ttl` to `Duration::ZERO` to verify on every request.

Verify the response before `response_cache_ttl` expires. Set it to `Duration::ZERO` to disable response retention.

A missing, expired, or incomplete completion yields `api.completion_not_found`.
A duplicate retained completion ID fails with `api.duplicate_completion_id` and
preserves the original receipt. An expired ID can be reused.

### Verification policies and TLS

`GatewayVerificationOptions` and `ModelVerificationOptions` accept TCB policies
and `Arc`-owned quote, GPU, and deployment verifiers. `DeploymentPolicy` adds a
model-aware async callback; it runs after the optional model deployment verifier.
Pass the existing image-provenance helpers through a deployment verifier to
require approved builds. The SDK has no built-in approved-deployment allowlist.

Gateway TLS binding is enabled by default. The client observes the certificate
on the Gateway attestation request and pins subsequent metadata, model evidence,
Chat, and signature requests before any HTTP bytes are written. Normal certificate
chain and hostname validation remain enabled. Redirects are disabled.

For a proxy that terminates TLS, set
`gateway_verification.include_spki_fingerprint = false`. This verifies the
signer-and-nonce report layout without claiming the proxy TLS key is attested.
`create_pinned_tls_client(&fingerprints)` is also available independently for
caller-authenticated pins; it accepts HTTPS only.

### Encryption and OHTTP

Chat fields are encrypted automatically for supported NEAR TEE models.
Set `disable_e2ee: true` to opt out; `e2ee: true` takes precedence and requires
E2EE, rejecting models without supported NEAR attestation. Ed25519 uses X25519,
HKDF-SHA256,
and XChaCha20-Poly1305; `SigningAlgo::Ecdsa` selects the secp256k1,
HKDF-SHA256, AES-256-GCM protocol. Every request gets a fresh response key.
Model keys are authenticated against the verified signing identity, including
the Ethereum address derivation for ECDSA.

Supported request fields include message content and content-part arrays,
reasoning, names, refusals, audio data, tool calls/definitions, function calls,
and tool choice.
Response decryption also handles tool results and logprob token/byte fields.
Routing metadata, roles, and token counts remain visible. Request fields outside
the supported transforms are sent as provided.

Both suites send `X-Encryption-Version: 3`. Each encrypted request field
authenticates the reply public key and a fixed field label through AEAD associated
data. V3 applies encryption to supported content when present, independently of
`X-Encrypt-All-Fields`; required fields follow the Chat Completions API schema.
Protected response containers must have the expected types, and protected values
must decrypt successfully. Partial tool-call deltas are supported.

V3 requires support in the model proxy and any gateway on the request path.
The SDK does not downgrade on failure. See the
[wire protocol](https://github.com/nearai/inference-proxy/blob/main/docs/e2ee.md)
for AAD encoding, ciphertext format, and field validation.

`prepare_e2ee_chat_request(request, &verified_model_key)` is the standalone
helper. It returns the encrypted `request` and `decrypt_json` / `decrypt_sse`
methods. It performs no network, attestation, or signature verification. Retain
encrypted wire bytes separately if using standalone receipt verification.

Set `ohttp: true` to encrypt the Chat HTTP exchange to the Gateway. This requires
Ed25519 and a valid Gateway-signed OHTTP key configuration. E2EE is independent.
The implementation uses chunked OHTTP and known/indeterminate-length BHTTP
responses, authenticates the final chunk, and rejects truncated or inconsistent
framing. Responses allow at most 32 informational (1xx) messages, each with
at most 1 MiB of fields; body content and trailing padding share a 1 GiB limit.
Evidence and signature requests remain ordinary HTTPS. Authorization
and configured custom headers are forwarded on the outer `/ohttp` request;
content and field-encryption headers remain inside it.

`verify_ohttp_key_config` authenticates raw configuration bytes against a verified
signer. `create_ohttp_client` wraps a caller-supplied reqwest client and an
already-authenticated configuration. The wrapper limits requests to its configured
origin; supply a client with redirects disabled (or a pinned client).

### Experimental direct endpoints

`DirectInferenceClient::new(base_url, api_key)` enables Chat E2EE automatically.
Its `verify(model)` returns the complete verified report set,
serving report, TLS binding, and verification timestamp. `with_options` accepts
`DirectInferenceClientOptions`. Set `disable_e2ee: true` to opt out of encryption.

Direct clients verify every supplied instance, require the serving report to be
in that set, and retain the selected signer group for receipt verification.
OHTTP is bound to the serving signer. `DirectAttestationClient` and the standalone
`verify_direct_model_attestation(s)` / `verify_direct_model_response` functions
support manual flows. Model names and instance IDs are endpoint metadata, not
quote-authenticated model identity claims.

Direct uses standard HTTPS. The inference request can reach a different instance
from the one verified during preflight. With E2EE disabled, that instance receives
the plaintext prompt.

### Existing Rust callers

Existing fetch and standalone verification methods remain available. Struct
literals for `ModelAttestation` and `VerifiedModelAttestation` now need
`signing_public_key: None` if no key was supplied. `FetchedGatewayAttestation`
adds `ohttp_attestation: None` for responses without OHTTP evidence. These are
source changes for callers constructing those types directly. New error/resource
enum variants also require updates to exhaustive matches.

## Verify System One decisions

Create a Gateway client with E2EE and OHTTP disabled. Send structured questions
with `client.systemone_create(&request).await`, then call
`client.verify_response(&result.decision_id).await` before using `result.data.answers`.

Self-hosted models use `x-model-pub-key` routing and verify the response against
the selected model signer, as Chat does. The endpoint must support this routing.
External models use Gateway signatures.

The [API reference](./api-reference.md#system-one-decisions) describes request
and result types. To try a complete application, run the
[Rust decision example](../../examples/README.md#rust-setup).

## Messages API

The Gateway client supports `POST /v1/messages` with attestation preflight,
TLS binding where available, and optional OHTTP (Ed25519). Requests preserve
Anthropic system/content blocks, tools, tool results, and other JSON fields;
available features depend on the Gateway and model. `anthropic-version` and
`anthropic-beta` headers are preserved. The built-in interface defaults to
`anthropic-version: 2023-06-01`.

Verify the top-level message `id` after JSON consumption, or
`message_start.message.id` after consuming the complete SSE stream through
`message_stop`. Tool-use IDs and the billing `Inference-Id` header are separate.
Verification uses the original request and response bytes and requires a
`gateway` receipt. This authenticates the Gateway's observation, not external
Anthropic model execution inside a TEE. Failed, incomplete, and cancelled streams
cannot yield a verified complete response. If receipt lookup is temporarily
unavailable, retry verification without sending inference again.

Messages field-level E2EE and Direct clients are rejected before network I/O,
matching the server's supported contract. Only Messages creation is supported.

```rust
let message = client.create_message(serde_json::json!({
    "model": "anthropic/claude-haiku-4-5",
    "max_tokens": 128,
    "messages": [{"role": "user", "content": "Hello"}]
})).await?;
let id = message["id"].as_str().ok_or("missing message ID")?;
client.verify_response(id).await?;
```

For streaming, use `message_request(body)` with `"stream": true`, then `send()`
and consume `response.body` to completion. Set custom Anthropic headers on the
request before sending. See the [example](../../examples/example-rs/src/gateway/messages.rs).

## Responses API

The Gateway client supports `POST /v1/responses` with the same authentication,
attestation preflight, TLS settings, and optional OHTTP as Chat. It preserves
input items, function tools, reasoning fields, and output events. The SDK forwards
`store: false` unchanged; stateless behavior is provided by the server. For
client-managed context, replay function calls with their matching outputs in
subsequent requests. Available features depend on the server and model.

Responses receipts must have `signature_kind: gateway`: they authenticate the
Gateway's exact request/response bytes, not a model signature over the final
Responses object. Receipt persistence is best-effort. A successful inference can
still have an unavailable receipt; retry receipt lookup when appropriate without
repeating inference. Consume the entire SSE stream before verifying its nested
`event.response.id`; output item IDs are not receipt IDs.

Field-level E2EE and Direct Responses are rejected before network I/O. OHTTP is
supported with Ed25519. Provider `reasoning.encrypted_content` is passed through
as opaque data and is separate from NEAR field encryption. Only creation is
supported; response retrieval, cancellation, deletion, and history endpoints are
outside this transport.

```rust
let response = client.create_response(serde_json::json!({
    "model": "z-ai/glm-5.3-flash", "input": "Reply with the word ok.", "store": false
})).await?;
let id = response["id"].as_str().ok_or("missing response ID")?;
let receipt = client.verify_response(id).await?;
```

For SSE, build `response_request(json!({ ... , "stream": true }))`, pass it to
`send`, and consume `InferenceResponse.body` to EOF. It contains original SSE
bytes; an application SSE decoder can read the nested response ID.

## Recommended flow

Treat deployment verification and response verification as separate stages.

| Stage | SDK calls | What it establishes |
| --- | --- | --- |
| Verify deployments | `fetch_gateway_attestation` → `verify_gateway_attestation`; `fetch_model_attestations` → `verify_model_attestation` | The Gateway and every returned model deployment satisfy their quote, policy, measurement, and signer checks; Gateway verification includes TLS peer binding by default. |
| Send chat | Your HTTP client | A request naming the canonical model ID used during preflight. Retain the exact request and response bytes. |
| Verify the completion receipt | `fetch_completion_signature` → response verifier selected by `signature.kind` | The exact bytes were signed by the corresponding verified signer. |

Complete both deployment checks before sending chat. The Gateway may return zero
or more model-attestation candidates: reject an empty preflight and verify every
returned candidate. Retain their verified results for the final stage rather
than fetching new attestations after the completion.
Use a canonical model ID and send `x-no-aliasing: true` with the completion
request so the preflight model and request name the same deployment.

## Verify Gateway and model deployments

This example explicitly selects `SigningAlgo::Ecdsa` for all evidence and
signature requests. Pass the same explicit algorithm to both attestation
fetches and the completion-signature fetch: the Gateway's report and signature
endpoints have different defaults. The APIs also accept `None` for individual
calls, but omitting the algorithm is not suitable for this three-stage flow.

```rust,no_run
use nearai_inference_sdk::{
    verify_gateway_attestation, verify_model_attestation, AttestationClient,
    GatewayAttestationFetchOptions, SigningAlgo, VerifiedGatewayAttestation,
    VerifiedModelAttestation,
};

const MODEL: &str = "z-ai/glm-5.3-flash";

async fn verify_deployments(
    client: &AttestationClient,
) -> Result<
    (
        VerifiedGatewayAttestation,
        Vec<VerifiedModelAttestation>,
    ),
    Box<dyn std::error::Error>,
> {
    let fetched_gateway = client
        .fetch_gateway_attestation(GatewayAttestationFetchOptions {
            signing_algo: Some(SigningAlgo::Ecdsa),
            ..Default::default()
        })
        .await?;
    let verified_gateway = verify_gateway_attestation(
        &fetched_gateway.attestation,
        &fetched_gateway.client_binding,
        None,
        Default::default(),
    )
    .await?;

    let fetched_model_attestations = client
        .fetch_model_attestations(MODEL, Some(SigningAlgo::Ecdsa), None)
        .await?;
    if fetched_model_attestations.attestations.is_empty() {
        return Err(std::io::Error::other("Gateway returned no model attestations").into());
    }

    let mut verified = Vec::with_capacity(fetched_model_attestations.attestations.len());
    for attestation in &fetched_model_attestations.attestations {
        verified.push(
            verify_model_attestation(
                attestation,
                &fetched_model_attestations.client_binding,
                None,
                Default::default(),
            )
            .await?,
        );
    }

    Ok((
        verified_gateway,
        verified,
    ))
}
```

Gateway fetches request a TLS SPKI fingerprint by default. The Rust client
captures the certificate peer for that same HTTPS evidence request, and
`verify_gateway_attestation` verifies the quote-bound fingerprint against it.
If the runtime cannot expose the TLS peer certificate, set
`include_spki_fingerprint: false` before fetching. That verifies the Gateway
quote's signer-and-nonce layout but makes no TLS identity claim.

Model fetches always request `include_tls_fingerprint=false`: the Gateway
connects to the model on the client's behalf, so a client cannot make a direct
model TLS binding.

## Send chat

After both preflight checks succeed, send the completion with the canonical
model ID and retain the original bytes. For streaming responses, retain the
original SSE bytes, including framing; do not parse and serialize them again.

## Verify the completion receipt

Configure the `client` below with `AttestationClient::new(Some(api_key))`, or
use `AttestationClient::new(None).with_headers(headers)` with an `Authorization`
header, before Gateway signature lookup. For workspace-scoped lookup, use a key
from the completion's organization and workspace, even when inference uses a
separate client.

Fetch the completion signature after the chat request completes, and choose the
verifier according to `signature.kind`. Retain `selected_model_attestation`, the verified
report used to select the request's routing/encryption public key, for the
model-signature check.

```rust,no_run
use nearai_inference_sdk::{
    verify_gateway_response, verify_model_response, AttestationClient,
    CompletionSignatureKind, SigningAlgo, VerifiedGatewayAttestation,
    VerifiedModelAttestation,
};

async fn verify_completion_response(
    client: &AttestationClient,
    completion_id: &str,
    request_body: &[u8],
    response_body: &[u8],
    gateway: &VerifiedGatewayAttestation,
    selected_model_attestation: &VerifiedModelAttestation,
) -> Result<(), Box<dyn std::error::Error>> {
    let signature = client
        .fetch_completion_signature(completion_id, Some(SigningAlgo::Ecdsa))
        .await?;

    match signature.kind {
        CompletionSignatureKind::ProviderTee => {
            verify_model_response(request_body, response_body, &signature, selected_model_attestation)?;
        }
        CompletionSignatureKind::Gateway => {
            verify_gateway_response(request_body, response_body, &signature, gateway)?;
        }
    }
    Ok(())
}
```

For `ProviderTee`, verify the exact request and response bytes against the model key
selected for the request. Use `find_model_attestations_for_signature` for all matching
reports. For `Gateway`, verify the same bytes against the Gateway signer.

Proving the path from the model through the Gateway requires evidence linking both
signers to the same response.

## Policy and trust roots

The default policy accepts `TcbStatus::UpToDate`, `TcbStatus::OutOfDate`, and
`TcbStatus::TdRelaunchAdvised`.
Model GPU evidence is verified when supplied; reports without it are accepted
by default. Set `ModelAttestationPolicy { gpu_evidence:
GpuEvidenceRequirement::Required, ..Default::default() }` when GPU evidence is
mandatory.

`AttestationVerifiers` and `ModelAttestationVerifiers` accept caller-owned
TDX quote, deployment, and—for models—GPU evidence verifiers. A supplied
verifier must return `Ok` only for evidence it accepts. The built-in Intel
verifier retrieves DCAP collateral from PCCS. The default NVIDIA verifier submits
evidence to NRAS, then verifies the overall JWT's ES384 signature against NVIDIA's
JWKS, issuer, expiration, not-before and issued-at times, and signed `eat_nonce`.
The overall verdict must be `true`; detached per-device claims are not consumed.
See [NVIDIA's claims reference](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html).

### Configure attestation service URLs

The built-in verifiers use these defaults:

| Service | URL |
| --- | --- |
| PCCS base | `https://api.trustedservices.intel.com` |
| NRAS evidence | `https://nras.attestation.nvidia.com/v3/attest/gpu` |
| NVIDIA signing keys | `https://nras.attestation.nvidia.com/.well-known/jwks.json` |

To use your own services, construct verifiers with custom URLs:

```rust,no_run
use nearai_inference_sdk::{
    verify_model_attestation, DefaultTdxQuoteVerifier, ModelAttestation,
    ModelAttestationVerifiers, ModelClientBinding, NrasGpuEvidenceVerifier,
    VerificationError, VerifiedModelAttestation,
};

async fn verify_with_proxies(
    attestation: &ModelAttestation,
    binding: &ModelClientBinding,
) -> Result<VerifiedModelAttestation, VerificationError> {
    let tdx_quote = DefaultTdxQuoteVerifier::new("https://attestation.example.com/pccs");
    let gpu_evidence = NrasGpuEvidenceVerifier::new(
        "https://attestation.example.com/nras/v3/attest/gpu",
    );
    verify_model_attestation(
        attestation,
        binding,
        None,
        ModelAttestationVerifiers {
            tdx_quote: Some(&tdx_quote),
            gpu_evidence: Some(&gpu_evidence),
            ..Default::default()
        },
    )
    .await
}
```

Pass the same `tdx_quote` verifier as `AttestationVerifiers { tdx_quote: Some(&tdx_quote),
..Default::default() }` for Gateway verification. Leave either verifier as
`None` to use the defaults above.

DCAP builds the SGX and TDX collateral paths beneath the PCCS base URL.
`NrasGpuEvidenceVerifier` accepts the complete GPU evidence POST URL. Signing
keys come from NVIDIA; call `with_jwks_url` to use another trusted key source.

## Verify an image's build provenance

Image provenance is optional. Use a digest from a verified deployment's
`app_compose` and choose the GitHub repository and workflow your application
trusts. Do not treat a compose variable's default image as the resolved image
when its value may be overridden.

```rust,no_run
use nearai_inference_sdk::{
    fetch_image_provenance, verify_image_provenance, ImageProvenancePolicy,
    VerifiedImageProvenance,
};

async fn verify_image(
    digest: &str,
) -> Result<VerifiedImageProvenance, Box<dyn std::error::Error>> {
    let mut policy = ImageProvenancePolicy::new(
        "nearai/compose-manager".to_owned(),
        ".github/workflows/build.yml".to_owned(),
    );
    policy.git_ref = Some("refs/heads/master".to_owned());
    // Set policy.commit as well when your application approves one source commit.
    let bundles = fetch_image_provenance(&policy.repository, digest, None).await?;
    let provenance = verify_image_provenance(&bundles, digest, &policy).await?;
    Ok(provenance)
}
```

The verifier accepts a bundle only after its Sigstore signature, certificate,
transparency-log evidence, artifact digest and signed SLSA source identity pass.
The SLSA source repository, ref and commit must match the certificate's
authenticated source claims, even without optional ref/commit pins.
`policy.commit` must then match that same source commit.
It tries every supplied bundle until one satisfies the policy. Fetching uses
GitHub's public API; supply an optional GitHub token for authenticated rate
limits. It is not a Gateway API key.

For a cross-repository reusable signing workflow, call
`verify_image_provenance_with_signer_identity` instead and pass its exact
certificate SAN URI, for example
`https://github.com/example/build-workflows/.github/workflows/attest.yml@refs/tags/v1`.
Keep `repository`, `workflow`, `git_ref` and `commit` in `policy` pointed at the
caller/source build, not the reusable workflow. The signer URI may end in a
branch/tag ref or commit SHA and is matched exactly. The verified result's
`git_ref` and `commit` describe the source; `certificate_identity` describes
the signer. Fetching still uses the source repository.

Verification uses `sigstore-verify`'s embedded Sigstore public-good trust-root
snapshot, without a runtime trust-root download. Keep the dependency updated
when Sigstore rotates trust material. This verifies build provenance, not
reproducibility, all deployment images, or the software currently serving a
model. Attestation verification does not call these helpers automatically.

To check required images from measured Compose, call
`verify_deployment_image_provenance` in your `DeploymentVerifier`:

```rust,no_run
use std::collections::BTreeMap;
use async_trait::async_trait;
use nearai_inference_sdk::{
    verify_deployment_image_provenance, DeploymentVerifier,
    ImageProvenancePolicy, MeasuredDeployment, VerificationError,
};

struct ApprovedImages(BTreeMap<String, ImageProvenancePolicy>);

#[async_trait]
impl DeploymentVerifier for ApprovedImages {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        verify_deployment_image_provenance(&deployment.app_compose, &self.0, None).await
    }
}
```

Populate the nonempty map with container image repository keys and your own
GitHub build policies, then pass this verifier through
`AttestationVerifiers.deployment` or `ModelAttestationVerifiers.deployment`.
The SDK checks the quote and Compose measurement binding before calling it.
Every configured repository is required, and every matching reference must
include a SHA-256 digest (a tag alongside the digest is allowed). Unlisted
literal images are ignored; any unresolved `$` image reference is rejected,
including defaults. This checks only images in the measured Compose, not model
runtime images loaded later by a launcher or another service.

### Model images deployed by Compose Manager

Use a model deployment callback to require the model-serving images and
manager startup image to come from approved builds:

```rust,no_run
use std::collections::BTreeMap;
use async_trait::async_trait;
use nearai_inference_sdk::{
    verify_compose_manager_deployment_image_provenance, DeploymentVerifier,
    ComposeManagerImagePolicy, ImageProvenancePolicy, MeasuredDeployment, VerificationError,
};

struct ModelImages {
    images: BTreeMap<String, ImageProvenancePolicy>,
    manager: ComposeManagerImagePolicy,
}

#[async_trait]
impl DeploymentVerifier for ModelImages {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        verify_compose_manager_deployment_image_provenance(
            deployment, &self.images, &self.manager, Default::default(),
        ).await
    }
}
```

For example, require `nearaidev/vllm-proxy-rs` from `nearai/inference-proxy` and
`nearaidev/compose-manager` from `nearai/compose-manager`, both using
`.github/workflows/build.yml`. Pass the verifier as
`ModelAttestationVerifiers.deployment`. Keep the manager repository and build
identity in `ComposeManagerImagePolicy`, separate from the compose image map.

On Gateway or Direct inference clients, set `model_verification.deployment`.
The policy runs for every model report and requires Compose Manager evidence in
each one. See the [API reference](./api-reference.md#compose-manager-deployment-images)
for file selection, GitHub access, and standalone verification options.

The evidence covers recorded deployment actions and the configured image builds.
Current runtime state requires separate evidence.

## Signature lookup access and retries

**A bearer credential is required for the Gateway signature API.** Configure
`AttestationClient::new(Some(api_key))`, or supply an `Authorization` header
through `with_headers` while leaving the API key option unset. Both paths authenticate signature
requests; a configured API key takes precedence over the supplied header. The
constructor permits omitted credentials for unauthenticated attestation report
retrieval, but Gateway signature lookup requires authentication.

For workspace-scoped lookup, use a key from the organization and workspace that
created the completion. A different key in that same workspace is sufficient.
When inference and attestation use separate clients, configure credentials on
both; the attestation client does not inherit the inference client's key. The
SDK cannot infer a workspace from a completion ID or check key ownership locally.

A signature HTTP 404 can mean that the signature is not ready, the ID is unknown,
the caller is outside its owning workspace, or the stored signature has no owner
metadata. These cases are indistinguishable to the SDK. The existing retryable
classification permits another attempt; it does not promise eventual success.
Signature fetch methods make one request per call and do not switch credentials
or automatically retry a 404. Bound application retries by both attempt count
and a deadline, and retry only when a signature is reasonably expected to become
available. Do not repeat inference to recover a missing receipt.

Use the original workspace's credentials for later retrieval, including after
switching workspaces. Historical signatures without recorded ownership may remain
unavailable regardless of retries. Already retrieved signatures can still be
verified locally with the corresponding bytes and attestation evidence. These
Gateway access rules do not change the Direct endpoint's authentication policy.

## Handle errors

Cloud client methods and evidence selection return `Result<T, ApiError>`.
That includes client configuration and input errors, such as an invalid custom
base URL, an API key that cannot be used in an HTTP header, or a non-provider
signature passed to model-evidence selection. These helpers retrieve or select
evidence; they do not verify it. Attestation and response verification
functions return `VerificationError` directly. Keep the boundaries separate:
client and selection code only handles `ApiError`, while explicit verification
code only handles `VerificationError`.

At either boundary, match the relevant error enum variant when practical. Its
`code()` provides a stable machine-readable code, and enum fields contain
code-specific diagnostic details. Display text is for people and must not be
parsed. `retryable()` means a new attempt at the failed external operation may
succeed. It does not mean that re-verifying the same evidence will succeed or
that an inference request should be replayed.

`AttestationClient::fetch_completion_signature` returns a signature or an
`ApiError::CompletionSignatureUnavailable { .. }` with code
`api.completion_signature_unavailable` when the Gateway returns a valid 2xx
unavailable envelope. The error preserves the service's
`provider_error_code` and `provider_message`.

```rust,no_run
use nearai_inference_sdk::{ApiError, AttestationClient};

async fn fetch_completion_signature(
    api_key: &str,
    completion_id: &str,
) -> Result<(), ApiError> {
    let client = AttestationClient::new(api_key.to_owned());
    match client.fetch_completion_signature(completion_id, None).await {
        Ok(_signature) => {}
        Err(ApiError::CompletionSignatureUnavailable {
            provider_error_code,
            provider_message,
        }) => {
            eprintln!("no usable signature ({provider_error_code}): {provider_message}");
        }
        Err(error) if error.retryable() => {
            eprintln!("the signature request may succeed on a later attempt");
        }
        Err(error) => return Err(error),
    }
    Ok(())
}
```

A completion-signature HTTP 404 is classified as retryable because it can be
observed before a completion reaches its terminal state. It can also mean an
inaccessible or unknown signature, including an unowned historical row. Follow
the access and bounded-retry rules above. A valid 2xx unavailable envelope is not
retryable: it reports that the Gateway cannot provide a usable signature for that
completion.
