# Python verification guide

Use this SDK to verify NEAR AI Cloud deployment attestations and completion
signatures. The recommended workflow starts with deployment evidence, then
sends a completion, then verifies the signature returned for that completion.
`signature.kind` is used only in the final step to select the right response
verifier.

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

The client always verifies Gateway attestation. It reads model metadata on a
session cache miss; `providerType='vllm'` with `attestationSupported=True`
requires every returned NEAR model report to pass before Chat. Other models use
Incognito mode, which verifies the Gateway only. Invalid metadata or failed
model verification stops Chat without falling back to Incognito.

For `provider_tee` receipts, read `verified.attestations` for every report sharing
the selected signer. For `gateway` receipts, read `verified.attestation`.

Chat E2EE is automatic for supported NEAR TEE models and uses a verified model key.
Set `e2ee=False` to opt out. Setting
`e2ee=True`, a model policy, or a deployment callback rejects Incognito models.

`signing_algo` defaults to `'ed25519'` and also accepts `'ecdsa'`. The selected
algorithm applies to evidence, encryption, routing, and response signatures.
Ed25519 uses XChaCha20-Poly1305; ECDSA uses AES-256-GCM.

Both algorithms send `X-Encryption-Version: 3`. Each encrypted request field
authenticates the fresh reply public key and a fixed field label as AEAD associated
data. V3 applies encryption to supported content when present, including tool calls
and logprob tokens/bytes, independently of `X-Encrypt-All-Fields`. Required fields
follow the Chat Completions API schema. Protected response containers must have
the expected types, and protected values must decrypt successfully. Partial
tool-call deltas are supported.

V3 requires support in the model proxy and any gateway on the request path.
The SDK does not downgrade on failure. See the
[wire protocol](https://github.com/nearai/inference-proxy/blob/main/docs/e2ee.md)
for AAD encoding, ciphertext format, and field validation.

Successful attestation checks are reused for 60 minutes per model across
`verify()`, Chat, Responses, Messages, and System One calls on the same client.
Set `attestation_cache_time_to_live_ms=0` to check every request.
`response_cache_time_to_live_ms` separately controls how long exact response
bytes remain available after completion; its default is also 60 minutes.

Gateway TLS identity is checked by default. After fetching its report, the client
pins subsequent requests to the observed TLS peer and runs Gateway verification
alongside model evidence retrieval and verification. The Gateway quote must
authenticate that peer's SPKI. All required checks, including configured deployment
policies and OHTTP evidence, must pass before caching the session or sending Chat.
When connecting through an aggregator that terminates TLS, use
`GatewayVerificationOptions(include_spki_fingerprint=False)`; that verifies the
Gateway evidence without claiming the aggregator's TLS identity is the Gateway's.

The client delivers decrypted content before response-signature verification.
Call `verify_response()` after fully consuming a stream. Any content displayed
before it succeeds is not yet signature-verified:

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

To use HTTPX2 with an OpenAI version that supports it, install `openai[httpx2]`
and replace `inference_client.http_client` with `inference_client.httpx2_client`.
Both adapters share the same supported endpoints, streaming, encryption, and
verification pipeline. The HTTPX2 adapter only converts types and stream
interfaces; the owner retains its HTTPX connections. Other SDKs accepting an
HTTPX2 client can use this property for the same supported endpoints.

Configure authentication on `InferenceClient`: its `api_key` or `headers` supplies
the authorization for model reports, metadata, Chat, and signature requests.
The client verifies Gateway evidence first, before sending authenticated requests.
Gateway and direct attestation requests omit `Authorization`, `api-key`, and `x-api-key`. An external
`AsyncOpenAI` client's API key does not override it. With header-only authentication,
you may give `AsyncOpenAI` a placeholder key; it is not sent to the server.

Use one reusable client for concurrent requests; each response is retained under
its completion ID. `InferenceClient` owns and closes the shared HTTP connections.
Closing the external OpenAI client only closes its adapter; receipts remain
available until the owning inference client closes or their cache entries expire.
The Gateway transport supports Chat Completions and [Responses](#responses-api) creation.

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

`verify(model)` returns Gateway evidence, every verified model report, and `verified_at`
(Unix milliseconds). Incognito models return Gateway evidence and an empty `models` tuple.

`DirectInferenceClient.verify(model)` returns the complete verified direct report
set, its serving entry and TLS binding, and `verified_at`. It has no Gateway
result. In both workflows, response signatures are still checked separately
with `verify_response(id)` after Chat.
Chat, Responses, Messages, and System One share the session warmed by `verify(model)`.
Use `await client.verify(model, force_refresh=True)` to refresh one model before expiry.
Other requests can use the current session while it is valid. A successful refresh starts a new cache lifetime.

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

OHTTP is disabled by default and requires `signing_algo='ed25519'` (the default).
The client verifies the advertised OHTTP configuration against the attested
Gateway signer. Missing or invalid OHTTP evidence prevents the inference request
from being sent.
The authenticated configuration is reused with the attestation cache.

`e2ee` is independent and defaults to `None` for both clients: Chat with
verified NEAR model evidence is encrypted automatically. Set `False` to opt out.
OHTTP protects the HTTP exchange to the Gateway, while `e2ee=True` encrypts
supported Chat fields to the model. Gateway OHTTP
also works with Incognito models, without providing model encryption.

JSON, streaming, and external `AsyncOpenAI` calls use the same interfaces.
`verify_response()` checks the inner request and response bodies before E2EE
decryption, not the outer OHTTP ciphertext. Gateway TLS pinning remains enabled.

Chat, Gateway Responses, and Messages can use OHTTP. Metadata, attestation, and signature
requests keep their normal HTTP paths. The configured endpoint or proxy must
serve `/ohttp` at its origin.
Authorization and explicitly configured custom headers are also sent on the
outer request for authentication; OHTTP does not hide them or the client's
network address from that endpoint.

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
signatures; the proxy can only forward the encrypted Chat fields. System One
decision content is not encrypted by this SDK.

## System One decisions

`systemone.create()` sends one non-streaming decision request. Use an active
decision model and an endpoint serving `/v1/systemone`. The client verifies the
Gateway and all applicable model reports before sending the request.

```python
async with InferenceClient(api_key, base_url=base_url) as inference_client:
    result = await inference_client.systemone.create(
        {
            'model': decision_model,
            'state': {'message': 'Please explain this briefly.'},
            'questions': {
                'brief': {'type': 'noul', 'instructions': 'Should the answer be brief?'}
            },
        }
    )
    verified = await inference_client.verify_response(result.decision_id)
    print(result.data['answers'])
```

`result.decision_id` comes from `X-Generation-Id`. Call `verify_response()` before
using the answers; it checks the exact bytes captured by the client. Gateway
receipts authenticate Gateway signing; provider TEE receipts authenticate the
model signer selected before the request. Self-hosted models use
`x-model-pub-key` routing, which the endpoint must support.

Use a Gateway client with `e2ee=None` or `False`, and OHTTP disabled. System One
returns a complete JSON response and shares Chat's attestation session per model.
Response retention and receipt retries follow the same
lifecycle as Chat. If a receipt is temporarily unavailable, retry
`verify_response(result.decision_id)`. Cancel the calling task to cancel the call.

### Use the official TypeSafe SDK

Install `nearai-inference-sdk` and `typesafe-sdk`; the official SDK installs
HTTPX2 automatically. Pass
`inference.httpx2_client` to `AsyncTypeSafeClient` for the HTTPX2
adapter; the NEAR client continues to use HTTPX for network I/O and verification.
The official SDK's API root excludes `/v1`, while the NEAR client's base URL
includes `/v1/`. TypeSafe requires a non-empty `api_key` even with an injected client;
for header-only authentication, pass a placeholder to TypeSafe and configure the
actual credentials on `InferenceClient`.

```python
from nearai_inference_sdk import InferenceClient
from typesafe_sdk import AsyncTypeSafeClient, Noul, RetryPolicy


async def decide(api_key: str, model: str) -> None:
    async with InferenceClient(
        api_key,
        base_url='https://cloud-api.near.ai/v1/',
        e2ee=False,
        ohttp=False,
    ) as inference:
        async with AsyncTypeSafeClient(
            api_key=api_key,
            base_url='https://cloud-api.near.ai',
            http_client=inference.httpx2_client,
            compression=False,
            retry=RetryPolicy(max_retries=0),
            timeout=60,
        ) as typesafe:
            result = await typesafe.system_one(
                model=model,
                state='I was charged twice.',
                questions={'billing': Noul(instructions='Is this about billing?')},
            )
        receipt_id = result.raw_http_response.headers['x-generation-id']
        await inference.verify_response(receipt_id)
        print(result.nouls['billing'].noul)
```

Use a canonical Jev model ID from your endpoint's catalog. System One accepts
uncompressed, nonstreaming JSON requests; keep E2EE, OHTTP, request compression
and automatic inference retries disabled. Retry transient receipt lookups through
`verify_response(receipt_id)`.

Read the receipt ID from `raw_http_response.headers['x-generation-id']`, rather
than the official SDK's upstream `request_id`. The official SDK parses the
response; the NEAR client verifies the captured JSON bytes. Self-hosted models
route to the preselected attested public key, and external models use Gateway
receipts. Closing the official client closes its borrowed adapter; keep the
owning `InferenceClient` open until verification finishes.

See the [runnable official SDK example](../../examples/example-py/gateway/systemone_with_typesafe_sdk.py).
Its [reusable helpers](../../examples/example-py/utils/systemone.py) keep the
verified transport configuration and receipt-ID extraction together. See the
[live E2E instructions](../../e2e/README.md#official-typesafe-sdk-integration) for
credential-gated validation against a deployed Gateway.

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

The Gateway client supports `POST /v1/responses` with the same authentication,
attestation preflight, TLS settings, and optional OHTTP as Chat. It preserves
input items, function tools, reasoning fields, and output events. The SDK forwards
`store=False` unchanged; stateless behavior is provided by the server. For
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

## Direct model endpoints

Experimental Direct clients use standard HTTPS. The inference request can reach a different instance
from the one verified during preflight. With E2EE disabled, that instance receives
the plaintext prompt.

```python
from nearai_inference_sdk import DirectInferenceClient

async with DirectInferenceClient(
    'https://glm-5-3-flash.completions.near.ai/v1/',
    api_key=direct_api_key,
    e2ee=True,
) as direct_client:
    completion = await direct_client.chat.completions.create(
        model='z-ai/glm-5.3-flash',
        messages=[{'role': 'user', 'content': 'Hello'}],
    )
    verified = await direct_client.verify_response(completion.id)
```

Every supplied report is verified before selecting a model key. Chat E2EE is
enabled by default, as for supported NEAR TEE models on the Gateway. Set
`e2ee=False` to opt out. Ed25519/ECDSA,
streaming, OHTTP, and `AsyncOpenAI(http_client=...)` use the same interfaces as
Gateway Chat. Response verification returns every verified
report sharing the selected signer, without identifying one particular CVM.

For a manual workflow:

```python
from nearai_inference_sdk import (
    DirectAttestationClient,
    verify_direct_model_attestations,
    verify_direct_model_response,
)

direct_client = DirectAttestationClient(direct_base_url, api_key=direct_api_key)
fetched_attestations = await direct_client.fetch_model_attestations(
    signing_algo='ed25519'
)
verified = await verify_direct_model_attestations(fetched_attestations)

# Application code sends Chat and retains its exact request and response bytes.
signature = await direct_client.fetch_completion_signature(
    completion_id, signing_algo='ed25519'
)
matching = verify_direct_model_response(
    request_body,
    response_body,
    signature,
    verified.attestations,
)
```

The top-level serving report must also occur in `all_attestations`. Direct fetch
currently requests `include_tls_fingerprint=false`, matching JavaScript. When
verifying caller-supplied TLS-bound evidence, every fingerprint is authenticated
by its own quote and the serving fingerprint must match the observed TLS peer.
The returned `spki_fingerprints` can be used with `create_pinned_tls_client`.

## Standalone workflow

The following flow uses a NEAR TEE model. For Incognito, verify Gateway evidence
and Gateway response signatures only. `fetch_model_metadata(model)` exposes
catalog capabilities; it does not perform cryptographic verification.

Create `client = AttestationClient(api_key)` once. It retrieves Gateway evidence
and signatures; the application sends Chat and retains the exact bytes.

## Verification lifecycle

| Stage | SDK calls | What a successful result establishes |
| --- | --- | --- |
| 1. Verify deployments | `fetch_gateway_attestation` → `verify_gateway_attestation`; `fetch_model_attestations` → `verify_model_attestation` | The Gateway deployment and every returned target-model deployment satisfy your evidence and policy checks. |
| 2. Send a completion | Optional `prepare_e2ee_chat_request` | Your application sends Chat and retains the completion ID and exact encrypted request and response bytes. |
| 3. Verify the response signature | `fetch_completion_signature` → verifier selected by `signature.kind` | The selected model or Gateway signer signed those exact bytes. |

Stage 1 is useful before inference: it lets an application reject a deployment
that does not meet its TCB, measurement, GPU, or Gateway-TLS requirements.
Each fetch is a fresh observation, so the application decides when to refresh
that evidence.

## 1. Verify Gateway and model deployments

Verify both deployments before sending the completion. Choose the signing
algorithm your application expects; this example uses ECDSA for all three
requests. Pass the same explicit algorithm to both attestation fetches and the
completion-signature fetch: the Gateway's report and signature endpoints have
different defaults.

```python
from nearai_inference_sdk import (
    AttestationClient,
    verify_gateway_attestation,
    verify_model_attestation,
)

MODEL = 'z-ai/glm-5.3-flash'
SIGNING_ALGO = 'ecdsa'


async def verify_deployments(client: AttestationClient):
    fetched_gateway = await client.fetch_gateway_attestation(
        signing_algo=SIGNING_ALGO,
    )
    verified_gateway = await verify_gateway_attestation(
        fetched_gateway.attestation,
        fetched_gateway.client_binding,
    )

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
    return verified_gateway, tuple(model_attestations)


verified_gateway, model_attestations = await verify_deployments(client)
```

`fetch_gateway_attestation()` and `fetch_model_attestations()` target the same
Gateway report endpoint, but ask for evidence with different client bindings:

- Gateway evidence requests an SPKI fingerprint by default. The Python SDK
  captures the peer fingerprint from that same HTTPS evidence request, and
  `verify_gateway_attestation` checks that the peer, quote, signer, and nonce
  agree.
- Model evidence requests no TLS fingerprint. The client connects to the
  Gateway rather than directly to a model CVM, so model verification checks the
  signer and nonce binding without making a client-to-model TLS claim.

The fetch helpers generate fresh nonces and reject a response whose echoed
nonce does not match. `fetch_model_attestations()` preserves every returned
model record. This deployment-first workflow rejects an empty collection and
verifies every returned record before inference. `verify_*_attestation` then
verifies the quote, measurements, deployment configuration, and policy.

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

The second form still verifies the Gateway quote, signer, nonce, deployment,
and policy. It does not make a claim about the TLS peer serving the evidence
request.

### Optional image build provenance

`fetch_image_provenance` retrieves a digest's GitHub attestation bundles.
`verify_image_provenance` verifies them against Sigstore's production trust root,
matches the signed artifact digest, and checks your expected repository and
workflow. The statement's source commit must match the verified certificate's
source commit, including when no commit pin is supplied. Set `ref` or `commit` to
restrict the accepted build further.

`verify_deployment_image_provenance` selects configured image repositories from
the measured app-compose JSON's `docker_compose_file` YAML. Every configured
repository must occur, and all matching service images must be digest-pinned.
Unrelated literal images are ignored; image references containing `$` are rejected.
Selection completes before any GitHub requests. The application supplies its
trusted image repositories and build policies:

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

The certificate's source repository, ref, and commit must still match the signed
build provenance.

The helpers are asynchronous. The deployment helper reports selection, request,
and verification failures as `VerificationError`; wrapped request failures retain
their retryability. Direct `fetch_image_provenance` failures raise `ApiError`.
Multiple bundles are tried until one satisfies all checks.

This proves the selected digest's build provenance. It does not approve the code,
rebuild the image, resolve compose-variable overrides,
or prove which containers are currently running.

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


# Replace the model-verification loop inside verify_deployments with:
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
on Gateway or Direct inference clients. The policy runs for every model report
and requires Compose Manager evidence in each one.

The evidence covers recorded deployment actions and the configured image builds;
current runtime state requires separate evidence. See the
[API reference](./api-reference.md#verify_compose_manager_deployment_image_provenance)
for options and evidence fields.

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

Preserve status codes and pagination cursors, and return content directly.
All pages are fetched through the configured endpoint. For browser callers, allow
`Accept` and `X-GitHub-Api-Version` and expose `Link` through CORS.
Keep GitHub credentials on the server and restrict the backend to the required
repositories and read-only routes. Bundle signatures, image policies, and file
hashes are verified locally by the SDK.

## 2. Send the completion and retain exact bytes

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

`prepared.request` contains the encrypted fields and E2EE/routing headers.
Send it using `httpx.AsyncClient`; when Gateway TLS verification is enabled, use
`create_pinned_tls_client(verified_gateway.tls_binding.spki_fingerprint)` instead.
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

The Gateway provides two signature kinds. They are different response signatures,
not two top-level deployment workflows:

| `signature.kind` | Call | A successful result establishes | It does not establish |
| --- | --- | --- | --- |
| `provider_tee` | `verify_model_response` | A verified model-serving TEE signer signed the exact request and response bytes. | Which Gateway deployment or TLS endpoint returned them. |
| `gateway` | `verify_gateway_response` | A verified Gateway signer signed the exact client-visible request and response bytes. | That an attested model executed or generated them. |

The Gateway can rewrite a response before returning it, for example while
normalizing a stream for OpenAI compatibility. A provider signature over the
upstream bytes cannot verify rewritten bytes, so the Gateway may return a
`gateway` signature for the final client-visible bytes. Always use the kind
returned for that completion; never infer it from signed text.

## Current evidence boundary

The two preflight attestations and the single completion signature do not yet
form a complete model-to-Gateway-to-final-bytes cryptographic chain.

- With `provider_tee`, model evidence and the model signature bind the
  model signer to the exact bytes, but do not bind those bytes to the Gateway
  deployment verified separately.
- With `gateway`, Gateway evidence and the Gateway signature bind the Gateway
  signer to the final client-visible bytes, but do not prove model execution or
  connect an upstream model response to those bytes.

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

# Replace the model-verification loop inside verify_deployments with:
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

`verify_gateway_attestation` accepts `AttestationPolicy` when an application
needs to restrict Gateway TCB statuses. `verifiers.tdx_quote` replaces the built-in
Intel DCAP quote verifier. The default NVIDIA verifier submits evidence to NRAS,
then verifies the overall JWT's ES384 signature against NVIDIA's JWKS, issuer,
expiration, not-before and issued-at times, and signed `eat_nonce`. The overall
verdict must be `true`; detached per-device claims are not consumed. See
[NVIDIA's claims reference](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html).
Set `verifiers.gpu_evidence` to use different trust roots or another verification
service. Every verifier callback must return only for evidence it accepts.

## Configure attestation service URLs

The built-in verifiers use these defaults:

| Service | URL |
| --- | --- |
| PCCS base | `https://api.trustedservices.intel.com` |
| NRAS evidence | `https://nras.attestation.nvidia.com/v3/attest/gpu` |
| NVIDIA signing keys | `https://nras.attestation.nvidia.com/.well-known/jwks.json` |

To use your own services, create verifier callbacks with custom URLs:

```python
from nearai_inference_sdk import (
    ModelAttestationVerifiers,
    create_tdx_quote_verifier,
    create_gpu_evidence_verifier,
)

verifiers = ModelAttestationVerifiers(
    tdx_quote=create_tdx_quote_verifier(
        pccs_url='https://attestation.example.com/pccs',
    ),
    gpu_evidence=create_gpu_evidence_verifier(
        nras_url='https://attestation.example.com/nras/v3/attest/gpu',
    ),
)
```

Pass `verifiers` to `verify_model_attestation`; Gateway verification accepts the
same quote callback through `AttestationVerifiers(tdx_quote=...)`.

DCAP builds the SGX and TDX collateral paths beneath `pccs_url`. `nras_url` is the
complete GPU evidence POST URL. Signing keys come from NVIDIA; set `jwks_url`
separately to use another trusted key source.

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
verified locally with the corresponding bytes and attestation evidence. These
Gateway access rules do not change the Direct endpoint's authentication policy.

## Handle retrieval and verification errors

For integrated Chat, OpenAI wraps transport errors in `APIConnectionError`;
inspect `error.__cause__` for the original SDK failure. `InferenceClient.send()`
and `verify_response()` expose SDK errors directly. A failed preflight sends no
Chat request, while a failed response check occurs after content was received.

`client.fetch_completion_signature()` returns one signature or raises a
structured error. A 2xx unavailable envelope raises `ApiError` with
`api.completion_signature_unavailable`; its details contain the service's
`providerErrorCode` and `providerMessage`.

An HTTP 404 raises `api.http_status` and remains retryable. It means no signature is
available to this caller for that ID. See the access and retry rules above; a
404 alone does not establish whether a signature exists or will become available.

`AttestationClient` methods and evidence selection raise `ApiError` for
request, HTTP, response-format, nonce, unavailable-signature,
candidate-selection, or helper-input failures. Explicit verification functions
raise `VerificationError` for local input, cryptographic, policy, and binding
failures. Handle each stage separately: client and selection handlers catch
`ApiError`, while explicit verification handlers catch `VerificationError`.

| Field | Meaning |
| --- | --- |
| `error.failure.code` | Stable code for an application to branch on. |
| `error.failure.details` (when present) | Code-specific diagnostic context. Do not parse `error.message`. |
| `error.retryable` | A new attempt at the failed external operation may succeed. It does not mean that re-verifying the same evidence will succeed or that an inference should be replayed. |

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
