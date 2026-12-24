# Rust verification guide

Use this SDK to verify NEAR AI Cloud deployments before requesting inference,
then verify the receipt returned for a particular completion. Use `InferenceClient`
for integrated verified inference, or retain exact bytes yourself when using the
standalone verification functions.

## Integrated Chat client

The [README example](../README.md#send-and-verify-a-chat-completion) sends
encrypted Chat and verifies its response. Use `InferenceClientOptions` to
configure the endpoint, credentials, encryption, and deployment policies.

The client verifies the Gateway before inference. For models that support NEAR
attestation, it also verifies the model deployment. E2EE, Golden Measurements,
and model deployment policies require NEAR model attestation.

### Streaming

Call `create_chat_completion_stream` to iterate over JSON chunks. Read through
the end of the stream before verifying the completion ID.

```rust
use futures_util::TryStreamExt;
use serde_json::json;

let mut stream = client.create_chat_completion_stream(json!({
    "model": "z-ai/glm-5.3-flash",
    "messages": [{"role": "user", "content": "Hello!"}]
})).await?;
let mut id = None;
while let Some(chunk) = stream.try_next().await? {
    if let Some(value) = chunk["id"].as_str() {
        id.get_or_insert_with(|| value.to_owned());
    }
}
client.verify_response(&id.ok_or("missing completion ID")?).await?;
```

`create_response_stream` and `create_message_stream` use the same iteration
pattern. For raw SSE bytes or response headers, use the endpoint's request
builder and `send`. [Rust examples](../../examples/README.md#rust-setup)

### Cache lifetime

Both caches default to one hour. Set `attestation_cache_ttl` to `Duration::ZERO`
to verify every request. Verify responses before `response_cache_ttl` expires.
Use `client.verify_with_options(model, VerifyOptions { force_refresh: true }).await?`
to refresh this model's attestations
and the shared [Golden catalog](../../GOLDEN_MEASUREMENTS.md#refresh-cached-data), if enabled.
Other requests can use the current session until it expires or a successful refresh replaces it.

### Verification policies and TLS

Use `GatewayVerificationOptions` and `ModelVerificationOptions` for TCB policies
and custom verifiers. Use `DeploymentPolicy` for model-aware deployment checks
and image provenance policies to restrict accepted builds.

Gateway requests use attested TLS pinning by default.

For an application proxy, set `gateway_verification.include_spki_fingerprint`
to `false`. For manual requests, `create_pinned_tls_client()` creates a transport
from verified fingerprints.

### Encryption and OHTTP

Chat and [image generation](api-reference.md#image-generation) use E2EE v4
to encrypt the full request and response payloads. The model name and any
Chat stream flag remain visible for routing. Image generation requires the
default model key. For Chat, set `e2ee_version: E2eeVersion::V3` to use v3
field encryption.
[Wire protocol](https://github.com/nearai/inference-proxy/blob/main/docs/e2ee.md)

`prepare_e2ee_chat_request(request, &verified_model_key)` returns the encrypted
request and `decrypt_json` / `decrypt_sse` helpers. Retain the encrypted request
and response bytes for standalone signature verification.

Set `ohttp: true` to encrypt encapsulated requests and responses to the Gateway. `Authorization` and configured forwarded headers remain on
the outer HTTP request. OHTTP requires Ed25519 and an endpoint serving `/ohttp`;
it can be enabled independently of E2EE.

For manual OHTTP, authenticate the key configuration with
`verify_ohttp_key_config`, then pass it to `create_ohttp_client`.

## Verify System One decisions

Create a Gateway client with E2EE and OHTTP disabled. Send structured questions
with `client.system_one(&request).await`, then call
`client.verify_response(&result.decision_id).await` before using `result.answers`.

The [API reference](./api-reference.md#system-one) describes request
and result types. To try a complete application, run the
[Rust decision example](../../examples/README.md#rust-setup).

## Messages API

Gateway clients support Messages creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the message `id` for JSON responses. For streams, verify
`message_start.message.id` after `message_stop`. Messages use Gateway receipts.

```rust
let message = client.create_message(serde_json::json!({
    "model": "anthropic/claude-haiku-4-5",
    "max_tokens": 128,
    "messages": [{"role": "user", "content": "Hello"}]
})).await?;
let id = message["id"].as_str().ok_or("missing message ID")?;
client.verify_response(id).await?;
```

Use `create_message_stream(body)` to read events through `message_stop`. To set
per-request HTTP headers, use `message_request` and `send`.
[Messages example](../../examples/example-rs/src/gateway/messages.rs)

## Responses API

Gateway clients support Responses creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the response `id` for JSON responses. For streams, verify
`event.response.id` after a terminal event or EOF. Responses use Gateway receipts.

```rust
let response = client.create_response(serde_json::json!({
    "model": "z-ai/glm-5.3-flash", "input": "Reply with the word ok.", "store": false
})).await?;
let id = response["id"].as_str().ok_or("missing response ID")?;
let receipt = client.verify_response(id).await?;
```

Use `create_response_stream(body)` and read the nested response ID from a
response lifecycle event. [Responses example](../../examples/example-rs/src/gateway/responses.rs)

## Recommended flow

Treat deployment verification and response verification as separate stages.

| Stage | SDK calls | What it establishes |
| --- | --- | --- |
| Verify deployments | `fetch_gateway_attestation` → `verify_gateway_attestation`; `fetch_model_attestations` → `verify_model_attestation` | The Gateway and every returned model deployment satisfy their quote, policy, measurement, and signer checks; Gateway verification includes TLS peer binding by default. |
| Send chat | Your HTTP client | A request naming the canonical model ID used during preflight. Retain the exact request and response bytes. |
| Verify the completion receipt | `fetch_completion_signature` → response verifier selected by `signature.kind` | The exact bytes were signed by the corresponding verified signer. |

For an attested model, require at least one report and verify every returned
report. Retain these results for response verification.

## Verify Gateway and model deployments

The standalone flow also uses `reqwest` directly:

```sh
cargo add reqwest@0.12
```

Use the same signing algorithm for attestation and signature requests.
This example uses ECDSA:

```rust,no_run
use nearai_inference_sdk::{
    create_pinned_tls_client, supports_near_model_attestation, verify_gateway_attestation,
    verify_model_attestation, AttestationClient, GatewayAttestationFetchOptions, GatewayTlsBinding,
    SigningAlgo, VerifiedGatewayAttestation, VerifiedModelAttestation,
};

const MODEL: &str = "z-ai/glm-5.3-flash";

async fn verify_deployments(
    client: AttestationClient,
) -> Result<
    (
        AttestationClient,
        reqwest::Client,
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

    let GatewayTlsBinding::Attested { spki_fingerprint } = &verified_gateway.tls_binding else {
        return Err(std::io::Error::other("Gateway TLS binding is required").into());
    };
    let http = create_pinned_tls_client(std::slice::from_ref(spki_fingerprint))?;
    let client = client.with_http_client(http.clone());
    let metadata = client.fetch_model_metadata(MODEL).await?;
    let mut model_attestations = Vec::new();
    // This example permits Gateway-only verification. If your application requires
    // model attestation, return an error when this check is false.
    if supports_near_model_attestation(&metadata) {
        let fetched_model_attestations = client
            .fetch_model_attestations(MODEL, Some(SigningAlgo::Ecdsa), None)
            .await?;
        if fetched_model_attestations.attestations.is_empty() {
            return Err(std::io::Error::other("Gateway returned no model attestations").into());
        }

        model_attestations.reserve(fetched_model_attestations.attestations.len());
        for attestation in &fetched_model_attestations.attestations {
            model_attestations.push(
                verify_model_attestation(
                    attestation,
                    &fetched_model_attestations.client_binding,
                    None,
                    Default::default(),
                )
                .await?,
            );
        }
    }

    Ok((client, http, verified_gateway, model_attestations))
}
```

Use the returned pinned HTTP client for Chat and the returned `AttestationClient`
for signature lookup. Both use the Gateway TLS identity verified during bootstrap.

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

async fn verify_response(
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

Use `find_model_attestations_for_signature` to obtain all verified reports
sharing the model receipt's signer. Gateway receipts use the verified Gateway.
Proving the path from the model through the Gateway requires evidence linking both
signers to the same response.

## Policy and trust roots

The default policy accepts `TcbStatus::UpToDate`, `TcbStatus::OutOfDate`, and
`TcbStatus::TdRelaunchAdvised`.
Model GPU evidence is verified when supplied; reports without it are accepted
by default. Set `ModelAttestationPolicy { gpu_evidence:
GpuEvidenceRequirement::Required, ..Default::default() }` when GPU evidence is
mandatory.

Set `cpu.intel` for Intel TDX quotes, `cpu.amd` for AMD SEV-SNP reports and
`gpu.nvidia` for NVIDIA evidence. The model's Intel verifier also checks the
Compose Manager quote when present, including on AMD models. Gateway verification
uses its own `cpu.intel` setting. When supplying offline collateral, leave all
hardware verifiers unset. You can still provide a `deployment` verifier.

### Configure attestation service URLs

The built-in verifiers use these defaults:

| Service | URL |
| --- | --- |
| PCCS base | `https://api.trustedservices.intel.com` |
| AMD KDS base | `https://kdsintf.amd.com` |
| NRAS evidence | `https://nras.attestation.nvidia.com/v3/attest/gpu` |
| NVIDIA signing keys | `https://nras.attestation.nvidia.com/.well-known/jwks.json` |

The built-in verifiers reuse verified Intel DCAP collateral, AMD KDS collateral
and NVIDIA signing keys for up to 30 seconds per service URL, including custom
URLs. They verify each CPU report and submit each GPU payload to NRAS once. If
the signing keys expire while waiting for the verdict or lack its key ID, the
SDK refreshes them once without resubmitting the payload. Caller-supplied
collateral bypasses these downloads and caches.

For Intel PCCS and AMD KDS, include any proxy path prefix in the base URL
and omit query strings and fragments. The SDK appends the collateral paths
and derives the VCEK query parameters from the AMD report.

Pass the full NRAS POST URL to `DefaultNvidiaGpuVerifier::new`. The SDK still
fetches signing keys from NVIDIA unless you pass a trusted key endpoint to
`with_jwks_url`.
NRAS and JWKS URLs can include query strings. The SDK rejects fragments.

```rust,no_run
use nearai_inference_sdk::{
    verify_model_attestation, CpuVerifiers, DefaultAmdCpuVerifier,
    DefaultIntelCpuVerifier, DefaultNvidiaGpuVerifier, GpuVerifiers, ModelAttestation,
    ModelAttestationVerifiers, ModelClientBinding, VerificationError,
    VerifiedModelAttestation,
};

async fn verify_with_proxies(
    attestation: &ModelAttestation,
    binding: &ModelClientBinding,
) -> Result<VerifiedModelAttestation, VerificationError> {
    let intel = DefaultIntelCpuVerifier::new("https://attestation.example.com/pccs");
    let amd = DefaultAmdCpuVerifier::new("https://attestation.example.com/kds");
    let nvidia = DefaultNvidiaGpuVerifier::new(
        "https://attestation.example.com/nras/v3/attest/gpu",
    )
    .with_jwks_url("https://attestation.example.com/nras/.well-known/jwks.json");
    verify_model_attestation(
        attestation,
        binding,
        None,
        ModelAttestationVerifiers {
            cpu: CpuVerifiers { intel: Some(&intel), amd: Some(&amd) },
            gpu: GpuVerifiers { nvidia: Some(&nvidia) },
            ..Default::default()
        },
    )
    .await
}
```

Standalone verification borrows the verifiers. Inference clients share
instances using `Arc`. Both Gateway and Direct clients accept `model_verification`.
To share a PCCS proxy across Gateway and model verification, configure both
independently.

```rust,no_run
use nearai_inference_sdk::{
    DefaultAmdCpuVerifier, DefaultIntelCpuVerifier, InferenceClientOptions,
};
use std::sync::Arc;

let intel = Arc::new(DefaultIntelCpuVerifier::new("https://attestation.example.com/pccs"));
let mut options = InferenceClientOptions::default();
options.gateway_verification.cpu.intel = Some(intel.clone());
options.model_verification.cpu.intel = Some(intel);
options.model_verification.cpu.amd = Some(Arc::new(DefaultAmdCpuVerifier::new(
    "https://attestation.example.com/kds",
)));
```

With no verifier configured for a vendor, the SDK uses its default. To supply
your own verification logic, implement `IntelCpuVerifier`, `AmdCpuVerifier`
or `NvidiaGpuVerifier`. The SDK still enforces the configured TCB policy and
checks the report and GPU nonce bindings.

### AMD model reports

`dstack_attestation` can contain either Intel TDX or AMD SEV-SNP evidence.
For AMD, check `snp_launch_measurement` in your deployment policy.
The SDK leaves the OS image hash unset.

`DefaultAmdCpuVerifier` checks Turin v5 reports against the SDK firmware baseline.
It fetches the revocation list and any missing certificates from AMD KDS.
Concurrent checks share downloads for the same URL. After SNP verification succeeds,
the SDK can reuse those certificates and revocation lists for up to 30 seconds.
It verifies each report separately. On HTTP 429, it waits for the delay in
`Retry-After`, or 10 seconds if the header is unavailable. It retries once if
the wait fits within the original 15-second timeout.

A custom `AmdCpuVerifier` receives `&SnpReportEvidence` with the raw report and
embedded certificates in wire order. An empty `cert_chain` means the certificates
must be obtained separately. The custom verifier replaces the built-in report
parser, KDS downloads, cache and hardware checks. It must authenticate the
report and enforce its own guest policy and firmware baseline before returning
`SnpReportVerificationResult`. The SDK treats success as `TcbStatus::UpToDate`
and uses the authenticated `report_data`, `host_data` and `measurement` to verify
client bindings and deployment measurements.

## Verify an image's build provenance

Use image provenance policies to require a GitHub repository, build workflow,
and optional source version for a container image digest.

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

Use `git_ref` or `commit` to pin the source version. An optional GitHub token
authenticates provenance retrieval.

For a cross-repository reusable signing workflow, call
`verify_image_provenance_with_signer_identity` instead and pass its exact
certificate SAN URI, for example
`https://github.com/example/build-workflows/.github/workflows/attest.yml@refs/tags/v1`.
Keep `repository`, `workflow`, `git_ref` and `commit` in `policy` pointed at the
caller/source build, not the reusable workflow. The signer URI may end in a
branch/tag ref or commit SHA and is matched exactly. The verified result's
`git_ref` and `commit` describe the source; `certificate_identity` describes
the signer. Fetching still uses the source repository.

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

Map required container image repositories to their GitHub build policies. Each
matching Compose image must include a literal SHA-256 digest. Pass the callback
through `AttestationVerifiers.deployment` or `ModelAttestationVerifiers.deployment`.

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

On Gateway inference clients, set `model_verification.deployment`.
The policy runs for every model report and requires Compose Manager evidence in
each one. See the [API reference](./api-reference.md#image-build-provenance)
for file selection, GitHub access, and standalone verification options.

## Experimental direct endpoints

The experimental Direct client sends Chat requests to the configured model
endpoint. It verifies every supplied model report before inference. E2EE is off
by default. Enable it to encrypt the prompt with a verified model key. A receipt
must match the selected model signer and includes all matching reports.

[Native Chat example](../../examples/example-rs/src/direct/chat_completions.rs) · [Standalone verification example](../../examples/example-rs/src/direct/chat_completions_bare.rs)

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
verified locally with the corresponding bytes and attestation evidence.

## Handle errors

Cloud retrieval and evidence selection return `ApiError`; verification returns
`VerificationError`. Integrated clients return `InferenceError`.

Match error variants or use `code()` and `retryable()` to handle failures.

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
