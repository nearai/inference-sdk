# Python verification guide

Verify deployments before inference, then verify the returned response signature.

Use `InferenceClient` for verified Chat with optional encryption, or the standalone functions
when your application needs to inspect evidence and control each step.

## Verified Chat client

```python
from nearai_inference_sdk import InferenceClient


async def chat(api_key: str) -> None:
    async with InferenceClient(api_key, e2ee=True) as inference_client:
        completion = await inference_client.chat.completions.create(
            model='z-ai/glm-5.3-flash',
            messages=[{'role': 'user', 'content': 'Hello'}],
            max_completion_tokens=128,
        )
        verified = await inference_client.verify_response(completion.id)
        print(verified.signature_kind)
        print(completion.choices[0].message.content)
```

The Gateway client verifies Gateway evidence and every returned model report
before inference. Models without NEAR model attestation use Gateway-only
verification by default. E2EE, Golden Measurements, and model deployment policies
require NEAR model attestation.

`verified.attestations` contains all reports sharing the selected model signer.
For a Gateway receipt, use `verified.attestation`.

Set `e2ee=True` to encrypt the Chat payload. `signing_algo` defaults to
`'ed25519'` and also accepts `'ecdsa'`.

Gateway requests use attested TLS pinning by default. For an application proxy,
set `GatewayVerificationOptions(include_spki_fingerprint=False)`.

For streaming Chat, call `verify_response()` when iteration finishes.

```python
stream = await inference_client.chat.completions.create(
    model='z-ai/glm-5.3-flash',
    messages=[{'role': 'user', 'content': 'Hello'}],
    stream=True,
)
completion_id = None
async for chunk in stream:
    completion_id = chunk.id
    if chunk.choices:
        print(chunk.choices[0].delta.content or '', end='', flush=True)

if completion_id is None:
    raise RuntimeError('Stream returned no completion ID')
verified = await inference_client.verify_response(completion_id)
```

For an existing OpenAI integration, reuse the client's HTTP transport:

```python
from openai import AsyncOpenAI

async with InferenceClient(api_key, e2ee=True) as inference_client:
    async with AsyncOpenAI(
        api_key=api_key,
        base_url=inference_client.base_url,
        http_client=inference_client.http_client,
        max_retries=0,
    ) as openai_client:
        completion = await openai_client.chat.completions.create(
            model='z-ai/glm-5.3-flash',
            messages=[{'role': 'user', 'content': 'Hello'}],
        )
    verified = await inference_client.verify_response(completion.id)
```

For OpenAI with HTTPX2, install `openai[httpx2]` and use
`inference_client.httpx2_client`.

Configure credentials on `InferenceClient` and keep it open through response
verification.

### Verify before the first Chat request

Call `verify(model)` to check the deployment while your application prepares its
first request and obtain the verified evidence for display or inspection:

```python
async with InferenceClient(api_key, e2ee=True) as inference_client:
    attestations = await inference_client.verify('z-ai/glm-5.3-flash')
    print('Gateway TCB:', attestations.gateway.tcb_status)
    for model_attestation in attestations.models:
        print('Model TCB:', model_attestation.tcb_status)

    # Application code prepares the conversation after verification succeeds.
    completion = await inference_client.chat.completions.create(
        model='z-ai/glm-5.3-flash',
        messages=[{'role': 'user', 'content': 'Hello'}],
    )
    verified = await inference_client.verify_response(completion.id)
```

`verify(model)` returns the verified Gateway, all model reports, and the
verification time. `models` is empty for Gateway-only verification.
Deployment verification is cached per model for one hour by default. Set
`attestation_cache_time_to_live_ms` to `0` to verify every request.
Use `await inference_client.verify(model, force_refresh=True)` to refresh this model's attestations
and the shared [Golden catalog](../../GOLDEN_MEASUREMENTS.md#refresh-cached-data), if enabled.
Other requests can use the current session until it expires or a successful refresh replaces it.

### Use OHTTP

Set `ohttp=True` to encapsulate Chat HTTP requests and responses to the Gateway:

```python
async with InferenceClient(api_key, ohttp=True) as inference_client:
    completion = await inference_client.chat.completions.create(
        model='z-ai/glm-5.3-flash',
        messages=[{'role': 'user', 'content': 'Hello'}],
    )
    verified = await inference_client.verify_response(completion.id)
    print(completion.choices[0].message.content)
```

OHTTP requires Ed25519 and an endpoint serving `/ohttp`.

OHTTP encrypts encapsulated requests and responses to the Gateway. `Authorization` and configured forwarded headers remain on the outer
HTTP request. Chat E2EE encrypts data for the model and can be combined with OHTTP.

Inference and response-verification calls use the same interfaces with OHTTP enabled.

### Connect through an application proxy

The proxy supplies the upstream NEAR AI credential. Configure its own
authentication through `headers`, and disable Gateway SPKI binding if the proxy
terminates TLS:

```python
from nearai_inference_sdk import GatewayVerificationOptions

async with InferenceClient(
    base_url='https://proxy.example/v1',
    headers={'Authorization': 'Bearer application-token'},
    e2ee=True,
    gateway_verification=GatewayVerificationOptions(include_spki_fingerprint=False),
) as inference_client:
    completion = await inference_client.chat.completions.create(
        model='z-ai/glm-5.3-flash',
        messages=[{'role': 'user', 'content': 'Hello'}],
    )
    verified = await inference_client.verify_response(completion.id)
```

Forward `/v1/model/{model}`, `/v1/attestation/report`, `/v1/chat/completions`,
`/v1/responses`, `/v1/messages`, and `/v1/signature/{id}`. For System One, also forward `POST /v1/systemone` and its
`X-Generation-Id` response header. Preserve URL-encoded model and signature IDs,
bodies, model-key routing, and encryption headers. A browser-facing proxy must
expose `X-Generation-Id` through CORS. The device verifies evidence and response
signatures; the proxy can only forward the encrypted Chat payload. System One
decision content is not encrypted by this SDK.

## System One decisions

`system_one()` sends a non-streaming decision request. Use an active
decision model and an endpoint serving `/v1/systemone`. The client verifies the
Gateway and all applicable model reports before sending the request.

```python
async with InferenceClient(api_key, base_url=base_url) as inference_client:
    result = await inference_client.system_one(
        model=decision_model,
        state={'message': 'Please explain this briefly.'},
        questions={
            'brief': {'type': 'noul', 'instructions': 'Should the answer be brief?'}
        },
    )
    verified = await inference_client.verify_response(result.decision_id)
    print(result.nouls['brief'].noul)
```

`result.decision_id` comes from `X-Generation-Id`. Pass it to `verify_response()`
before using the answers.

Use a Gateway client with E2EE and OHTTP disabled.

### Use the official TypeSafe SDK

Pass `http_client=inference_client.httpx2_client` to `AsyncTypeSafeClient` from
`typesafe_sdk`. Use the Gateway URL without its trailing `/v1/` and set
`compression=False`. Set `retry=RetryPolicy(max_retries=0)` on `AsyncTypeSafeClient`
so `InferenceClient` handles retries.

Pass `result.raw_http_response.headers['x-generation-id']` to
`inference_client.verify_response()`. [Runnable example](../../examples/example-py/gateway/systemone_with_typesafe_sdk.py)

## Messages API

Gateway clients support Messages creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the message `id` for JSON responses. For streams, verify
`message_start.message.id` after `message_stop`. Messages use Gateway receipts.

```python
message = await client.messages.create(
    model='anthropic/claude-haiku-4-5',
    max_tokens=128,
    messages=[{'role': 'user', 'content': 'Hello'}],
)
receipt = await client.verify_response(message.id)
print(receipt.signature_kind, message.content)
```

Set `stream=True` for typed Anthropic events. An external `AsyncAnthropic` can use
`http_client=client.http_client`, `base_url='https://cloud-api.near.ai'`, and
`max_retries=0`; the inference client's base URL includes `/v1/`. Its configured
authentication governs model reports, inference, and signature requests; Gateway attestation omits authentication headers.
See the [native example](../../examples/example-py/gateway/messages.py) and
[official SDK example](../../examples/example-py/gateway/messages_with_anthropic_sdk.py)
for JSON and streaming calls with receipt verification.

## Responses API

Gateway clients support Responses creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the response `id` for JSON responses. For streams, verify
`event.response.id` after a terminal event or EOF. Responses use Gateway receipts.

```python
response = await client.responses.create(
    model='z-ai/glm-5.3-flash',
    input='Reply with the word ok.',
    store=False,
)
receipt = await client.verify_response(response.id)
print(receipt.signature_kind, response.output_text)
```

Set `stream=True` and use `async for` for typed Responses events. An external
`AsyncOpenAI` client can use the same API through `http_client=client.http_client`.

## Standalone workflow

This flow verifies a NEAR TEE model. For Gateway-only models, use Gateway
attestation and Gateway response verification.

Bootstrap Gateway verification with `AttestationClient(api_key)`, then pass a
pinned HTTP client to a second `AttestationClient` for model reports, metadata,
and signatures. The application sends Chat and retains the exact bytes.

## Verification lifecycle

| Stage | SDK calls | What a successful result establishes |
| --- | --- | --- |
| 1. Verify deployments | `fetch_gateway_attestation` → `verify_gateway_attestation`; `fetch_model_attestations` → `verify_model_attestation` | The Gateway deployment and every returned target-model deployment satisfy your evidence and policy checks. |
| 2. Send a completion | Optional `prepare_e2ee_chat_request` | Your application sends Chat and retains the completion ID and exact encrypted request and response bytes. |
| 3. Verify the response signature | `fetch_completion_signature` → verifier selected by `signature.kind` | The selected model or Gateway signer signed those exact bytes. |

## 1. Verify Gateway and model deployments

Verify both deployments before sending the completion. Choose the signing
algorithm your application expects; this example uses ECDSA for all three
requests. Pass the same explicit algorithm to both attestation fetches and the
completion-signature fetch: the Gateway's report and signature endpoints have
different defaults.

```python
from nearai_inference_sdk import (
    AttestationClient,
    create_pinned_tls_client,
    supports_near_model_attestation,
    verify_gateway_attestation,
    verify_model_attestation,
)

MODEL = 'z-ai/glm-5.3-flash'
SIGNING_ALGO = 'ecdsa'


async def verify_model_deployments(client: AttestationClient):
    metadata = await client.fetch_model_metadata(MODEL)
    if not supports_near_model_attestation(metadata):
        # This example permits Gateway-only verification. If your application
        # requires model attestation, raise an exception here before sending the request.
        return ()

    fetched_model_attestations = await client.fetch_model_attestations(
        MODEL,
        signing_algo=SIGNING_ALGO,
    )
    if not fetched_model_attestations.attestations:
        raise RuntimeError('Gateway returned no model attestations')

    model_attestations = []
    for attestation in fetched_model_attestations.attestations:
        model_attestations.append(
            await verify_model_attestation(
                attestation,
                fetched_model_attestations.client_binding,
            )
        )
    return tuple(model_attestations)


bootstrap_client = AttestationClient(api_key)
fetched_gateway = await bootstrap_client.fetch_gateway_attestation(
    signing_algo=SIGNING_ALGO,
)
verified_gateway = await verify_gateway_attestation(
    fetched_gateway.attestation,
    fetched_gateway.client_binding,
)
assert verified_gateway.tls_binding.kind == 'attested'
async with create_pinned_tls_client(
    verified_gateway.tls_binding.spki_fingerprint
) as pinned_tls_client:
    client = AttestationClient(api_key, http_client=pinned_tls_client)
    model_attestations = await verify_model_deployments(client)
    # Run stages 2 and 3 here, inside this context.
```

### Gateway TLS identity

The default Gateway fetch requests and verifies quote-bound TLS identity:

```python
fetched_gateway = await client.fetch_gateway_attestation(
    signing_algo=SIGNING_ALGO,
)
verified_gateway = await verify_gateway_attestation(
    fetched_gateway.attestation,
    fetched_gateway.client_binding,
)
assert verified_gateway.tls_binding.kind == 'attested'
```

If the runtime cannot observe the peer certificate, request evidence without an
SPKI fingerprint instead:

```python
fetched_gateway = await client.fetch_gateway_attestation(
    signing_algo=SIGNING_ALGO,
    include_spki_fingerprint=False,
)
verified_gateway = await verify_gateway_attestation(
    fetched_gateway.attestation,
    fetched_gateway.client_binding,
)
assert verified_gateway.tls_binding.kind == 'none'
```

### Optional image build provenance

`fetch_image_provenance` retrieves Sigstore bundles; `verify_image_provenance`
checks the image digest and GitHub build policy. Set `ref` or `commit` to restrict
the source version.

Use `verify_deployment_image_provenance` in a deployment callback to check
required container images from measured Compose:

```python
from nearai_inference_sdk import (
    AttestationVerifiers,
    ImageProvenancePolicy,
    MeasuredDeployment,
    verify_deployment_image_provenance,
    verify_gateway_attestation,
)

image_policies = {
    'ghcr.io/example/gateway': ImageProvenancePolicy(
        repository='example/gateway',
        workflow='.github/workflows/build.yml',
        ref='refs/heads/main',
    ),
}


async def check_gateway_images(deployment: MeasuredDeployment) -> None:
    await verify_deployment_image_provenance(deployment.app_compose, image_policies)


verified_gateway = await verify_gateway_attestation(
    fetched_gateway.attestation,
    fetched_gateway.client_binding,
    verifiers=AttestationVerifiers(deployment=check_gateway_images),
)
```

For a reusable signing workflow, keep `repository`, `workflow`, `ref`, and
`commit` pointed at the source build. Set `signer_identity` to the exact reusable
workflow identity, for example:

```python
policy = ImageProvenancePolicy(
    repository='example/gateway',
    workflow='.github/workflows/build.yml',
    ref='refs/heads/main',
    signer_identity=(
        'https://github.com/example/build-workflows/'
        '.github/workflows/sign.yml@refs/tags/v1'
    ),
)
```

#### Model images deployed by Compose Manager

A model's measured `app_compose` can describe the launcher rather than containers
deployed later. Use the Compose Manager helper for the recorded model deployment:

```python
from nearai_inference_sdk import (
    ComposeManagerImagePolicy,
    ImageProvenancePolicy,
    MeasuredDeployment,
    ModelAttestationVerifiers,
    verify_compose_manager_deployment_image_provenance,
    verify_model_attestation,
)

model_image_policies = {
    'nearaidev/vllm-proxy-rs': ImageProvenancePolicy(
        repository='nearai/inference-proxy',
        workflow='.github/workflows/build.yml',
    ),
}


async def check_model_images(deployment: MeasuredDeployment) -> None:
    await verify_compose_manager_deployment_image_provenance(
        deployment,
        model_image_policies,
        compose_manager_image_policy=ComposeManagerImagePolicy(
            image_repository='nearaidev/compose-manager',
            repository='nearai/compose-manager',
            workflow='.github/workflows/build.yml',
        ),
    )


# Replace the model-verification loop inside verify_model_deployments with:
model_attestations = []
for attestation in fetched_model_attestations.attestations:
    model_attestations.append(
        await verify_model_attestation(
            attestation,
            fetched_model_attestations.client_binding,
            verifiers=ModelAttestationVerifiers(deployment=check_model_images),
        )
    )
```

This callback requires the configured image builds in the authenticated
deployment record, including the manager's startup image.

Use `compose_file` to select a project's file and `compose_repository` to change the
trusted repository. Configure this callback as `model_verification.verifiers.deployment`
on Gateway inference clients. The policy runs for every model report
and requires Compose Manager evidence in each one.

See the [API reference](./api-reference.md#image-build-provenance)
for file selection and GitHub access options.

#### GitHub API access

Requests use `https://api.github.com` by default, with optional `github_token`
authentication. When using a GitHub token in a frontend is impractical, set
`github_api_url` to a GitHub-compatible endpoint on your backend. The backend
supplies the GitHub credentials; the SDK ignores `github_token` when
`github_api_url` is set.

The API base URL must be absolute HTTP(S), without credentials, a query, or
a fragment. The SDK preserves its path prefix and appends these GitHub API routes:

| Path appended to the API URL | Response |
| --- | --- |
| `/repos/{owner}/{repo}/attestations/{digest}?per_page=100` | GitHub JSON with inline `attestations[].bundle` and a `Link` header for pagination. |
| `/repos/{owner}/{repo}/contents/{file}?ref={commit}` | Exact file bytes, requested with `Accept: application/vnd.github.raw+json`. |

The custom endpoint must preserve GitHub status codes, pagination, and response bodies.

## 2. Send the completion and retain exact bytes

Chat E2EE uses v4 to encrypt the full request and response payloads. The model name and stream flag remain visible for routing.
Set `version=3` on `prepare_e2ee_chat_request` to use v3 field encryption.
[Wire protocol](https://github.com/nearai/inference-proxy/blob/main/docs/e2ee.md)

After deployment verification succeeds, send the completion with the canonical
model ID. For model-signature compatibility, send `x-no-aliasing: true` and
retain the request bytes exactly as sent and response bytes exactly as received.
Do not parse and serialize them again: JSON whitespace, key order, SSE framing,
or text encoding changes the signed bytes.

Your application must retain:

- the canonical model ID;
- the completion ID returned by the Gateway;
- the exact request bytes; and
- the exact response bytes, including streaming framing when applicable.

### Encrypt a standalone request

After verifying all model attestations, select a public key from a verified result before
Chat. `find_model_attestations_for_signature` is used later, when the response
signature is available; it is not the encryption-key selector.

```python
import httpx
from nearai_inference_sdk import E2eeModelKey, prepare_e2ee_chat_request

selected_model_attestation = next(
    attestation
    for attestation in model_attestations
    if attestation.signer.signing_algo == SIGNING_ALGO
    and attestation.signing_public_key is not None
)
model_key = E2eeModelKey(
    signing_algo=selected_model_attestation.signer.signing_algo,
    public_key=selected_model_attestation.signing_public_key,
)
request = httpx.Request(
    'POST',
    'https://cloud-api.near.ai/v1/chat/completions',
    headers={'Authorization': f'Bearer {api_key}', 'Accept-Encoding': 'identity'},
    json={'model': MODEL, 'messages': [{'role': 'user', 'content': 'Hello'}]},
)
prepared = await prepare_e2ee_chat_request(request, model_key)
request_body = prepared.request.content
```

`prepared.request` contains the encrypted payload and E2EE/routing headers.
Send it using the same `pinned_tls_client`, inside the `async with` block from stage 1.
Pass the response to `await prepared.decrypt_response(response)` for JSON or SSE
decryption. Retain the original encrypted response bytes separately for step 3.
Each prepared request owns a fresh response-decryption key.

See [`examples/example-py/gateway/chat_completions_bare.py`](../../examples/example-py/gateway/chat_completions_bare.py) for the
complete streaming and non-streaming flow, including byte capture and TLS pinning.

## 3. Verify the returned completion signature

Configure the `client` below with `api_key` or, with that argument unset,
`headers["Authorization"]` for Gateway signature lookup.
For workspace-scoped lookup, use a key from the completion's organization and
workspace, even when inference uses a separate client.

Fetch the signature after the completion has reached its terminal state. A
provider signature selects the matching signer group from stage 1; a Gateway
signature uses the verified Gateway result. Multiple reports can share a signer.

```python
from nearai_inference_sdk import (
    find_model_attestations_for_signature,
    verify_gateway_response,
    verify_model_response,
)

# completion_id, request_body, and response_body came from your completion
# request. verified_gateway and model_attestations came from stage 1.
signature = await client.fetch_completion_signature(
    completion_id,
    signing_algo=SIGNING_ALGO,
)

if signature.kind == 'provider_tee':
    # Keep the routing/encryption key selected before sending the request.
    verify_model_response(
        request_body,
        response_body,
        signature,
        selected_model_attestation,
    )
    matching_attestations = find_model_attestations_for_signature(
        model_attestations,
        signature,
    )
else:
    verify_gateway_response(
        request_body,
        response_body,
        signature,
        verified_gateway,
    )
```

`matching_attestations` contains every verified report sharing the response signer.

`signature.kind` selects the response verifier:

| `signature.kind` | Call | Verifies |
| --- | --- | --- |
| `provider_tee` | `verify_model_response` | A verified model-serving TEE signer signed the exact request and response bytes. |
| `gateway` | `verify_gateway_response` | A verified Gateway signer signed the exact client-visible request and response bytes. |

## Set policy and trust roots

The default policy accepts `UpToDate`, `OutOfDate`, and `TDRelaunchAdvised`
TCB statuses. GPU evidence is verified when present; require it when your
application needs it:

```python
from nearai_inference_sdk import (
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    verify_model_attestation,
)

policy = ModelAttestationPolicy(
    accepted_tcb_statuses=('UpToDate',),
    gpu_evidence='required',
)
verifiers = ModelAttestationVerifiers(
    deployment=verify_deployment_release,
)

# Replace the model-verification loop inside verify_model_deployments with:
model_attestations = []
for attestation in fetched_model_attestations.attestations:
    model_attestations.append(
        await verify_model_attestation(
            attestation,
            fetched_model_attestations.client_binding,
            policy=policy,
            verifiers=verifiers,
        )
    )
```

`verify_deployment_release` is application code. It receives the measured
deployment and must raise for every deployment the application does not accept.
The SDK authenticates measured values; the callback decides which values are
acceptable.

Use `AttestationPolicy` for Gateway TCB requirements. A custom `IntelCpuVerifier`
receives the encoded TDX quote and returns a `TdxQuoteVerificationResult`.
A custom `AmdCpuVerifier` receives `SnpReportEvidence` and returns a
`SnpReportVerificationResult`.
A custom `NvidiaGpuVerifier` receives the NVIDIA payload and raises on failure.
All callbacks can be synchronous or asynchronous.

## Configure attestation service URLs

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

Set `nras_url` to the full NRAS POST URL. The SDK still fetches signing keys
from NVIDIA unless you set `jwks_url` to a trusted key endpoint.
NRAS and JWKS URLs can include query strings. The SDK rejects fragments.

```python
from nearai_inference_sdk import (
    AttestationVerifiers,
    CpuVerifiers,
    GpuVerifiers,
    ModelAttestationVerifiers,
    create_default_amd_cpu_verifier,
    create_default_intel_cpu_verifier,
    create_default_nvidia_gpu_verifier,
)

cpu = CpuVerifiers(
    intel=create_default_intel_cpu_verifier(
        pccs_url='https://attestation.example.com/pccs',
    ),
    amd=create_default_amd_cpu_verifier(
        kds_url='https://attestation.example.com/kds',
    ),
)
gpu = GpuVerifiers(
    nvidia=create_default_nvidia_gpu_verifier(
        nras_url='https://attestation.example.com/nras/v3/attest/gpu',
        jwks_url='https://attestation.example.com/nras/.well-known/jwks.json',
    ),
)
verifiers = ModelAttestationVerifiers(cpu=cpu, gpu=gpu)
gateway_verifiers = AttestationVerifiers(cpu=cpu)
```

Pass `verifiers` to `verify_model_attestation`, `verify_direct_model_attestations`,
or `ModelVerificationOptions`. The Intel callback also verifies any Compose
Manager quote. Pass `gateway_verifiers` to `verify_gateway_attestation` or
`GatewayVerificationOptions` as the `verifiers` argument. Gateway quotes use
only the Intel CPU verifier.

The old `tdx_quote` and `gpu_evidence` verifier fields, `TdxQuoteVerifier` and
`GpuEvidenceVerifier` types, and `create_tdx_quote_verifier` and
`create_gpu_evidence_verifier` factories are deprecated. Each configured
`cpu.intel` or `gpu.nvidia` callback takes precedence over its old field.
The policy and verified result still use `gpu_evidence`.

### AMD model reports

`dstack_attestation` can contain either Intel TDX or AMD SEV-SNP evidence.
For AMD, check `snp_launch_measurement` in your deployment policy.
The SDK leaves the OS image hash unset.

Your `cpu.amd` callback replaces the built-in SNP verifier and bypasses the
KDS client and cache. It must verify the raw `report` signature, certificate
chain, guest policy and firmware baseline. The `cert_chain` list is empty
when the envelope omits certificates. Return authenticated `report_data`
(64 bytes), `host_data` (32 bytes) and `measurement` (48 bytes), or raise on
failure. The SDK still requires the policy to accept `UpToDate` and checks
deployment and request bindings.

The built-in verifier fetches the revocation list and missing certificates from AMD KDS.
Concurrent checks share downloads for the same URL. After SNP verification succeeds,
the SDK can reuse those certificates and revocation lists for up to 30 seconds.
It verifies each report separately. On HTTP 429, it waits for the delay in
`Retry-After`, or 10 seconds if the header is unavailable. It retries once if
the wait fits within the original 15-second timeout.

## Direct model endpoints

The experimental Direct client sends Chat requests to the configured model
endpoint. It verifies every supplied model report before inference. E2EE is off
by default. Enable it to encrypt the prompt with a verified model key. A receipt
must match the selected model signer and includes all matching reports.

[Native Chat example](../../examples/example-py/direct/chat_completions.py) · [Standalone verification example](../../examples/example-py/direct/chat_completions_bare.py)

## Signature lookup access and retries

**A bearer credential is required for the Gateway signature API.** Configure
`api_key`, or supply an `Authorization` header through `headers["Authorization"]`
while leaving the API key option unset. Both paths authenticate signature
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

## Handle retrieval and verification errors

Request and evidence-selection failures use `ApiError`; verification failures use
`VerificationError`. Use `get_sdk_error()` for exceptions wrapped by OpenAI or
Anthropic; see the [API reference](./api-reference.md#errors).

| Field | Meaning |
| --- | --- |
| `error.failure.code` | Stable code for an application to branch on. |
| `error.failure.details` (when present) | Code-specific diagnostic context. |
| `error.retryable` | Whether retrying the failed operation may succeed. |

```python
from nearai_inference_sdk import ApiError

try:
    signature = await client.fetch_completion_signature(completion_id)
except ApiError as error:
    match error.failure.code:
        case 'api.completion_signature_unavailable':
            print('The completion has no usable signature')
        case 'api.http_status' if error.retryable:
            print('A later signature request may succeed')
        case _:
            raise
```
