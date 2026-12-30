# Python verification guide

`InferenceClient` checks deployments before sending inference data.
After reading the response, call `client.verify_response(id)` to authenticate it.
[Standalone inference](./api-reference.md#standalone-inference) sends directly.
Pass a fresh receipt for each request you want to verify.

These examples run inside an async function with `api_key` set to your NEAR AI Cloud key.
See the [quickstart](../README.md) for a complete program and the
[API reference](./api-reference.md) for request types and options.

## Send an E2EE chat completion

```python
from nearai_inference_sdk import InferenceClient

model = 'z-ai/glm-5.3-flash'
messages = [{'role': 'user', 'content': 'Hello!'}]

async with InferenceClient(api_key, e2ee=True) as client:
    completion = await client.chat.completions.create(model=model, messages=messages)
    receipt = await client.verify_response(completion.id)
    print(receipt.signature_kind, completion.choices[0].message.content)
```

The client verifies the Gateway and pins its TLS public key before checking
model capabilities. For models supporting NEAR attestation, it requires at
least one report and verifies every report by default. Other models use
Gateway-only verification. E2EE, Golden Measurements and model policies
require model evidence.

`e2ee=True` encrypts the full payload for Chat, Embeddings and image generation. The model ID
and Chat stream flag remain visible for routing. Chat also supports field
encryption with `e2ee_version=3`. For v4 Chat, `model_key_mode='ephemeral'`
selects a verified replica at random and requires a model signature. The client
can skip failed replicas if at least one eligible replica remains.

If the service rejects an ephemeral key, the client tries another verified
key or refreshes the reports on its next attempt. An ordinary rate limit
keeps the same key. Standalone retries always keep the supplied key.

### Use a post-quantum profile

Install `pip install 'nearai-inference-sdk[pq]'`. Select `'ml-dsa-65'` or
`'ml-dsa-87'` explicitly. The SDK does not fall back to a classical algorithm.

```python
model = 'Qwen/Qwen3.8-27B'
async with InferenceClient(api_key, signing_algo='ml-dsa-65', e2ee=True) as client:
    completion = await client.chat.completions.create(model=model, messages=messages)
    verified = await client.verify_response(completion.id)
    print(verified.signature_kind)
```

- With encryption off, only the Gateway is verified. Model policies and
  Golden Measurements require model evidence and cannot be used in this mode.
- With E2EE v4, the client selects an ephemeral key pair automatically.
  The attested X-Wing key encrypts the request. The same report binds the
  ML-DSA key that signs the response. The public deployment result contains
  the selected report. Golden Measurements checks it again after a key change.
  Explicit key rejection retires the key for the next call without replaying
  the request. Model signature lookup makes at most three attempts per call.
- For the [standalone example](./api-reference.md#standalone-inference), use
  `VerifyDeploymentOptions(signing_algo='ml-dsa-65', model_key_mode='ephemeral')`
  to select a key. Pass `deployment.model_key` and `e2ee=True` for inference.
  For plaintext, set `signing_algo` in both verification and inference options
  and omit the key mode.

The standalone form passes the selected key and the TLS pin explicitly.

```python
from nearai_inference_sdk import (
    ChatCompletionOptions,
    VerifyDeploymentOptions,
    create_chat_completion,
    create_pinned_tls_client,
    create_response_receipt,
    verify_deployment,
    verify_response,
)

deployment = await verify_deployment(
    model,
    options=VerifyDeploymentOptions(
        signing_algo='ml-dsa-65', model_key_mode='ephemeral'
    ),
)
pin = deployment.gateway.tls_binding.spki_fingerprint
if not pin or not deployment.model_key:
    raise RuntimeError('Missing TLS pin or model key')
receipt = create_response_receipt()
async with create_pinned_tls_client(pin) as http:
    completion = await create_chat_completion(
        model=model,
        messages=messages,
        options=ChatCompletionOptions(
            api_key=api_key,
            http_client=http,
            e2ee=True,
            model_key=deployment.model_key,
            receipt=receipt,
        ),
    )
    await verify_response(
        receipt,
        gateway=deployment.gateway,
        models=deployment.models,
        api_key=api_key,
        http_client=http,
    )
```

See [endpoint support and receipt IDs](./api-reference.md#post-quantum-endpoints).

### Use OHTTP

Set `ohttp=True` with the default Ed25519 signing algorithm to encrypt the
HTTP exchange to the Gateway. The SDK authenticates the Gateway's OHTTP
key configuration. Authorization and forwarded headers can remain visible
to the relay. For Chat, Embeddings and image generation, combine OHTTP with E2EE to protect
the payload all the way to the model.

### Cache deployment verification

Call `verify_deployment` to inspect the evidence before sending a prompt.
The client reuses verified deployments per model for one hour by default.
Set `attestation_cache_time_to_live_ms=0` to disable reuse after the check
completes. Standalone `verify_deployment` fetches fresh reports on every call.

```python
async with InferenceClient(golden_measurements=True) as client:
    first = await client.verify_deployment(model)
    again = await client.verify_deployment(model)
    fresh = await client.verify_deployment(model, force_refresh=True)
    print(first.verified_at, again.verified_at, fresh.verified_at)
```

`force_refresh=True` refreshes this model's reports and the online Golden
catalog if enabled. Other requests can reuse the current session until it
expires or the refresh succeeds.
[Cache example](../../examples/example-py/cache_reuse.py)

### Check Golden Measurements

With `golden_measurements=True`, the client compares the Gateway and the model
reports in the deployment result with the signed catalog before each inference attempt,
including cache hits. For standalone requests, enable the check in
`VerifyDeploymentOptions` when calling `verify_deployment`. To share the online
catalog and its Compose files, pass the same verifier from
`create_default_golden_measurements_verifier()`.
[Golden Measurements](../../GOLDEN_MEASUREMENTS.md) · [Client example](../../examples/example-py/verify_golden_measurements.py)

## Verify a response

For a stream, capture the ID and finish reading before calling `verify_response`.
To keep unverified text out of the UI, buffer it until verification succeeds.

```python
async with InferenceClient(api_key, e2ee=True) as client:
    stream = await client.chat.completions.create(
        model=model, messages=messages, stream=True
    )
    completion_id = None
    parts = []
    async with stream:
        async for chunk in stream:
            completion_id = chunk.id or completion_id
            if chunk.choices:
                parts.append(chunk.choices[0].delta.content or '')
    if not completion_id:
        raise RuntimeError('Missing completion ID')
    receipt = await client.verify_response(completion_id)
    print(''.join(parts))
```

`receipt.signature_kind` identifies the signer of the original request and
response bytes. For `provider_tee`, `receipt.attestations` lists all verified
reports sharing the selected model signer. For `gateway`, inspect the Gateway
report in `receipt.attestation`. A signed response can still report a failed
or incomplete operation.

The client keeps the bytes until verification reaches a final result or the
receipt expires. Receipts expire one hour after the body finishes by default.
Call `client.clear_response_cache()` to discard them or set
`response_cache_time_to_live_ms=0` to disable retention.

### Use the official OpenAI SDK

Pass the verified HTTPX2 client to `AsyncOpenAI`. Disable provider retries
when the inference client manages them. Verify the ID on the same NEAR client.

```python
from openai import AsyncOpenAI

async with (
    InferenceClient(api_key, e2ee=True, max_retries=1) as client,
    AsyncOpenAI(
        api_key=api_key,
        base_url=client.base_url,
        http_client=client.httpx2_client,
        max_retries=0,
    ) as sdk,
):
    completion = await sdk.chat.completions.create(model=model, messages=messages)
    await client.verify_response(completion.id)
    print(completion.choices[0].message.content)
```

## Verify embeddings

With Ed25519 or ECDSA, the model signs embedding receipts with or without
E2EE. With ML-DSA, the Gateway signs plaintext responses and the model
signs E2EE v4 responses.

Use `result.id` to verify embeddings and [image generation](../../examples/example-py/image_generation.py)
with any signing algorithm. For plaintext [ML-DSA](./api-reference.md#post-quantum-endpoints),
the ID comes from the `Inference-Id` header.

```python
async with InferenceClient(api_key, e2ee=True) as client:
    result = await client.embeddings.create(
        model='Qwen/Qwen3-Embedding-0.6B', input=['hello', 'world']
    )
    await client.verify_response(result.id)
    print([len(item.embedding) for item in result.data])
```

For a [standalone batch](./api-reference.md#standalone-inference),
use `create_embedding` with a fresh receipt and the verified key for the embedding model.
[Client example](../../examples/example-py/embeddings.py) · [OpenAI example](../../examples/example-py/embeddings_with_openai_sdk.py)

## Responses and Messages

Both endpoints require Gateway signatures. Leave E2EE off. OHTTP is
available with Ed25519. For JSON, verify the returned response or message ID.

For `stream=True`, save `event.response.id` at `response.created` for
[Responses](../../examples/example-py/responses.py) or `event.message.id`
at `message_start` for [Messages](../../examples/example-py/messages.py).
Finish reading the stream before verifying that ID.

Both official SDKs accept `client.httpx2_client`. Set `max_retries=0` on
the provider SDK. Pass `client.base_url` to
[OpenAI](../../examples/example-py/responses_with_openai_sdk.py).
For [Anthropic](../../examples/example-py/messages_with_anthropic_sdk.py),
use `client.base_url.removesuffix('/v1/')` because the SDK appends `/v1/messages`.

## System One decisions

Leave E2EE and OHTTP off. Call `await client.system_one(**request)` and
verify `decision.decision_id` before using `decision.answers`. The ID comes
from `X-Generation-Id`. [Decision example](../../examples/example-py/systemone.py)

### Use the official TypeSafe SDK

Pass `client.httpx2_client` to `AsyncTypeSafeClient` with the API root before
`/v1`, `compression=False` and `retry=RetryPolicy(max_retries=0)`. Verify
`result.raw_http_response.headers['x-generation-id']` with the NEAR client.
[TypeSafe example](../../examples/example-py/systemone_with_typesafe_sdk.py)

## Connect through an application proxy

If your backend terminates TLS and adds the Cloud key, set `base_url` to
the proxy's API root. The client sees the proxy's certificate. Disabling
the Gateway TLS binding means you trust the proxy for that connection.

```python
from nearai_inference_sdk import GatewayVerificationOptions

async with InferenceClient(
    base_url='https://proxy.example.com/v1/',
    gateway_verification=GatewayVerificationOptions(include_spki_fingerprint=False),
) as client:
    await client.verify_deployment(model)
```

Forward the inference routes you use plus `GET /v1/model/{model}`,
`GET /v1/attestation/report` and `GET /v1/signature/{id}`. Preserve encoded
IDs, queries, signed bodies and SSE framing. Forward `X-Generation-Id` for
System One. For OHTTP, forward `POST /ohttp` at the origin root. Use
credentials from the same workspace for inference and signature lookup.
The Gateway report request omits `Authorization`, `Api-Key` and `X-API-Key`.
Keep secrets out of other headers sent before Gateway authentication.

## Set deployment policy

A Gateway policy runs before model lookup. A model policy runs for each
verified report and receives the model ID you requested. Both callbacks
can be synchronous or asynchronous. Raise an exception to reject a deployment.

For example, require a specific Gateway App ID, GPU evidence and a verified
Compose Manager. The example also requires an Intel TCB status of `UpToDate`.

Intel verification returns the evaluated TCB status and advisory IDs. For
AMD SEV-SNP, `UpToDate` and an empty advisory list are compatibility values.
The built-in SNP verifier checks a minimum firmware baseline. Custom SNP
verifiers must enforce their own requirements.

```python
from nearai_inference_sdk import (
    GatewayVerificationOptions,
    GatewayVerificationPolicy,
    ModelVerificationOptions,
    ModelVerificationPolicy,
)


def check_gateway(deployment):
    if deployment.runtime_measurements.app_id != expected_gateway_app_id:
        raise ValueError('Unexpected Gateway App ID')


def require_manager(model, deployment):
    if deployment.compose_manager is None:
        raise ValueError(f'{model} requires a verified Compose Manager')


async with InferenceClient(
    gateway_verification=GatewayVerificationOptions(
        policy=GatewayVerificationPolicy(deployment=check_gateway),
    ),
    model_verification=ModelVerificationOptions(
        policy=ModelVerificationPolicy(
            accepted_tcb_statuses=('UpToDate',),
            gpu_evidence='required',
            deployment=require_manager,
        ),
    ),
) as client:
    await client.verify_deployment(model)
```

The client reuses accepted deployments until the session refreshes.
For a standalone check, pass these policies to `verify_deployment` through
`VerifyDeploymentOptions`. Only proceed with inference after the check succeeds.

## Configure attestation service URLs

The Gateway and Compose Manager use Intel TDX. Model reports can contain
Intel TDX or AMD SEV-SNP evidence and optional NVIDIA GPU evidence.
For SEV-SNP, inspect `snp_launch_measurement` in the runtime measurements.
The OS image hash is unset. Golden Measurements rejects SEV-SNP deployments
that use Compose Manager.

Use base URLs without queries or fragments for Intel PCCS and AMD KDS.
If the PCCS lacks the root revocation list, the SDK can fetch it from
`certificates.trustedservices.intel.com`. For NVIDIA, use the full NRAS
and JWKS URLs. Changing NRAS leaves the signing key source unchanged.
Choose a trusted source for those keys.

To use trusted proxies, pass the following settings to `gateway_verification`
and `model_verification` on the client.

```python
from nearai_inference_sdk import (
    GatewayAttestationVerifiers,
    CpuVerifiers,
    GatewayVerificationOptions,
    GpuVerifiers,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    create_default_amd_cpu_verifier,
    create_default_intel_cpu_verifier,
    create_default_nvidia_gpu_verifier,
)

intel = create_default_intel_cpu_verifier(
    pccs_url='https://attestation.example.com/pccs'
)
cpu = CpuVerifiers(
    intel=intel,
    amd=create_default_amd_cpu_verifier(kds_url='https://attestation.example.com/kds'),
)
gpu = GpuVerifiers(
    nvidia=create_default_nvidia_gpu_verifier(
        nras_url='https://attestation.example.com/nras/v3/attest/gpu',
        jwks_url='https://attestation.example.com/nras/.well-known/jwks.json',
    ),
)
gateway_checks = GatewayVerificationOptions(
    verifiers=GatewayAttestationVerifiers(cpu=CpuVerifiers(intel=intel))
)
model_checks = ModelVerificationOptions(
    verifiers=ModelAttestationVerifiers(cpu=cpu, gpu=gpu)
)
```

Each verifier can reuse Intel or AMD collateral or NVIDIA signing keys for
up to 30 seconds. Each GPU challenge still requires a fresh verdict.
[Model verification example](../../examples/example-py/verify_model_attestation.py)

## Verify Gateway requests manually

Verify the Gateway's TLS binding before sending credentials. Use the pinned
connection for inference and signature lookup. Verify each model report
with the client binding from the same fetch.

```python
from nearai_inference_sdk import (
    create_pinned_tls_client,
    fetch_gateway_attestation,
    fetch_model_attestations,
    verify_gateway_attestation,
    verify_golden_measurements,
    verify_model_attestation,
)

fetched = await fetch_gateway_attestation(signing_algo='ed25519')
gateway = await verify_gateway_attestation(fetched.attestation, fetched.client_binding)
binding = gateway.tls_binding
if binding.kind != 'attested' or binding.spki_fingerprint is None:
    raise RuntimeError('Missing Gateway TLS binding')

async with create_pinned_tls_client(binding.spki_fingerprint) as http:
    reports = await fetch_model_attestations(
        model, api_key=api_key, http_client=http, signing_algo='ed25519'
    )
    models = [
        await verify_model_attestation(report, reports.client_binding)
        for report in reports.attestations
    ]
    await verify_golden_measurements(gateway, models)
```

For E2EE, keep the report you selected and call `prepare_e2ee_chat_request`
with its model key. Send `prepared.request`. Capture the request and response
body bytes before decrypting. Use `prepared.decrypt_response` to read the
completion ID. Re-encoding JSON or joining decoded stream events can change
the signed bytes.

Look up the signature with `fetch_completion_signature` and the same signing
algorithm. For `provider_tee`, call `verify_model_response` with the selected
report. For `gateway`, call `verify_gateway_response` with the verified
Gateway. Signer matching alone cannot authenticate the response.

### Verify evidence offline

The [offline example](../../examples/example-py/verify_offline.py)
verifies the Gateway and model reports with downloaded hardware collateral.
It then uses the verified reports to fetch the Golden catalog and required
Compose files for a separate offline check. To transfer the catalog, use
[`catalog.export_materials()`](./api-reference.md#golden-measurements).
Protect the original client bindings and trusted NVIDIA public keys.

## Signature lookup access and retries

Use a bearer credential from the original workspace. HTTP 404 can mean
the signature is pending, unknown or inaccessible. Retry `client.verify_response(id)`
or standalone `verify_response` with the same receipt to repeat only the lookup.
If you fetch the signature separately, retry `fetch_completion_signature` with
`receipt.id`. Passing `signature` to `verify_response` skips the lookup entirely.

`max_retries` defaults to zero. OpenAI, Anthropic and TypeSafe apply their
own retry and timeout policies to inference methods. A retry can repeat a
request the server already accepted. A partially read stream never restarts.

`client.send`, the HTTPX adapters, deployment checks and signature lookups
retry transient network errors and HTTP 408, 409, 429 and 5xx. Model metadata,
attestation reports and signature lookups also retry 425. Signature lookups
can retry 404. `x-should-retry` overrides the status decision. Delays above
120 seconds in `retry-after-ms` or `Retry-After` stop these retries.

Hardware and Golden downloads have a separate 30-second budget including
waits and reads. Intel requests for one quote share that budget. Each
download allows two retries for transient network errors or HTTP 408,
429 and 5xx. AMD KDS uses a 10-second fallback for 429 without a delay.

## Handle errors

Provider SDKs can wrap `ApiError` and `VerificationError`. Use `get_sdk_error`
to find the underlying failure and branch on its code.

```python
from nearai_inference_sdk import get_sdk_error

try:
    async with InferenceClient(api_key, e2ee=True) as client:
        await client.verify_deployment(model)
except Exception as error:
    sdk_error = get_sdk_error(error)
    if sdk_error is not None:
        print(sdk_error.failure.code)
        if sdk_error.partial_result is not None:
            print(len(sdk_error.partial_result.models), 'model reports verified')
    raise
```

If the Gateway check succeeds before a later failure, `partial_result` can
contain the Gateway and the model reports accepted so far. Treat this
evidence as diagnostic only. The client blocks inference after a failed check.
