# Python SDK API reference

Import functions, classes and result types from `nearai_inference_sdk`.
Use `InferenceClient` to reuse verified deployments and retain receipts by ID.
Use [standalone functions](#standalone-inference) to control when to verify a deployment.

| Client method | Standalone function | Result after `await` |
| --- | --- | --- |
| `client.verify_deployment(model)` | `verify_deployment(model)` | `AttestationVerificationResult` |
| `client.chat.completions.create(...)` | `create_chat_completion(...)` | `ChatCompletion` or `ChatCompletionsStream` |
| `client.embeddings.create(...)` | `create_embedding(...)` | `CreateEmbeddingResponse` or `Base64EmbeddingResponse` |
| `client.images.generate(...)` | `generate_image(...)` | `ImagesResponse` |
| `client.responses.create(...)` | `create_response(...)` | `Response` or `ResponsesStream` |
| `client.messages.create(...)` | `create_message(...)` | `Message` or `MessagesStream` |
| `client.system_one(...)` | `system_one(...)` | `SystemOneDecision` by default |
| `client.verify_response(id)` | `verify_response(receipt, gateway=..., models=...)` | `VerifiedCompletionResult` |
| `client.send(request)` | — | `httpx.Response` |

[Options](#client-options) · [Deployments and receipts](#deployments-and-receipts) · [Manual verification](#manual-verification) · [Errors](#errors) · [Migration](#migration)

## Client setup

```python
from nearai_inference_sdk import InferenceClient

async with InferenceClient(api_key) as client:
    evidence = await client.verify_deployment(model)
    print(evidence.gateway.tcb_status)
```

Keep the client open through receipt verification. Outside `async with`,
call `await client.aclose()` when finished.

For OpenAI, Anthropic and TypeSafe, pass `http_client=client.httpx2_client`.
Use `client.http_client` for integrations that expect `httpx.AsyncClient`.
Each adapter closes independently.

`await client.send(request)` accepts an `httpx.Request` that posts to a
supported endpoint under `client.base_url`. Read and close the response.

## Standalone inference

All five standalone inference functions send the request directly. They skip
model metadata, attestation and Golden Measurements checks. For example, this
call sends one Chat request using the default HTTPS connection.

```python
from nearai_inference_sdk import ChatCompletionOptions, create_chat_completion

completion = await create_chat_completion(
    model=model, messages=messages, options=ChatCompletionOptions(api_key=api_key)
)
```

To encrypt a Chat request, call `verify_deployment` first. Pass the verified
model key and a pinned HTTPX client to `create_chat_completion`. Use a fresh
`ResponseReceipt` for each request you want to verify.

```python
from nearai_inference_sdk import (
    ChatCompletionOptions,
    create_chat_completion,
    create_pinned_tls_client,
    create_response_receipt,
    verify_deployment,
    verify_response,
)

deployment = await verify_deployment(model)
pin = deployment.gateway.tls_binding.spki_fingerprint
if pin is None or deployment.model_key is None:
    raise RuntimeError('Missing verified TLS pin or model key')

async with create_pinned_tls_client(pin) as http:
    receipt = create_response_receipt()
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
print(completion.choices[0].message.content)
```

For JSON and streaming responses, finish reading the body before verifying.
`receipt.id` raises `api.completion_not_found` until the SDK captures an ID.
If the stream later fails, the ID remains available and `verify_response`
raises the stream error.

The receipt keeps the signed bytes, ID and routing information. It holds no
credentials or deployment reports. Release it when finished.

[Standalone JSON and streaming example](../../examples/example-py/chat_completions_standalone.py)

All standalone inference options accept `api_key`, `base_url`, `headers`, `signing_algo` and
`max_retries` with the [client defaults](#client-options). They also accept a
caller-owned `http_client` and an optional `receipt`. For OHTTP, pass the client
from `create_ohttp_client(deployment.ohttp_key_config, ...)` to a supported endpoint.

| Function | Options | Additional fields |
| --- | --- | --- |
| `create_chat_completion` | `ChatCompletionOptions` | `model_key`, `e2ee`, `e2ee_version`, `model_key_mode` |
| `create_embedding` | `EmbeddingOptions` | `model_key`, `e2ee` (v4 only) |
| `generate_image` | `ImageGenerationOptions` | `model_key`, `e2ee` (v4 only) |
| `create_response` | `ResponseOptions` | `model_key` |
| `create_message` | `MessageOptions` | — |
| `system_one` | `SystemOneOptions` | `model_key` |

Pass the verified `deployment.model_key` to pin routing across retries. A standard
key also works with encryption off. For ephemeral Chat, set
`model_key_mode='ephemeral'` in `VerifyDeploymentOptions` and pass the returned
key with `e2ee=True` in `ChatCompletionOptions`. The key carries its mode.
A manual `ModelKey` without a mode can still use an explicit request mode.
Conflicting modes fail before sending.
[Routing and signatures by endpoint](../../ARCHITECTURE.md#routing-and-signatures)

## Post-quantum endpoints

Use the [PQ extra](./verification-guide.md#use-a-post-quantum-profile) for
ML-DSA. Send JSON POST requests without query parameters. OHTTP, E2EE v3
and System One are unavailable with these profiles.

| Mode | Endpoints | Signature lookup ID | Signer |
| --- | --- | --- | --- |
| Plaintext | Chat, Text Completions, Responses, Messages | Response or stream ID | Gateway |
| Plaintext | Embeddings, image generation | `Inference-Id` response header | Gateway |
| E2EE v4 | Chat, Embeddings, image generation | Decrypted response or stream ID | Selected model |

Use `client.send(request)` for Text Completions. For embeddings and image
generation, `result.id` contains the receipt ID in both modes.

Embeddings and image generation accept `stream=False` in plaintext.
Omit `stream` when encrypting requests to these endpoints.

## Inference endpoints

Use the request types below and the `openai`, `ant` and `typesafe` namespaces
for nested types. The [verification guide](./verification-guide.md)
includes streaming and official SDK examples.

### Chat Completions

`POST /v1/chat/completions` · `ChatCompletionsCreateParams`

```python
completion = await client.chat.completions.create(model=model, messages=messages)
await client.verify_response(completion.id)
```

For `stream=True`, take `id` from a completion chunk. Chat supports OHTTP
and E2EE with a verified model key. [Chat example](../../examples/example-py/chat_completions.py)

### Embeddings

`POST /v1/embeddings` · `EmbeddingCreateParams`

```python
result = await client.embeddings.create(model=model, input=['hello', 'world'])
await client.verify_response(result.id)
vector = result.data[0].embedding
```

Set `encoding_format='float'` for numeric vectors or `'base64'` for strings.
Both formats expose the receipt ID as `result.id`.
[Native example](../../examples/example-py/embeddings.py) · [OpenAI example](../../examples/example-py/embeddings_with_openai_sdk.py)

### Image generation

`POST /v1/images/generations` · `ImageGenerateParams`

```python
result = await client.images.generate(model=model, prompt='A small sailboat')
await client.verify_response(result.id)
```

[Image generation example](../../examples/example-py/image_generation.py)

### Responses

`POST /v1/responses` · `ResponsesCreateParams`

```python
response = await client.responses.create(model=model, input=prompt, store=False)
await client.verify_response(response.id)
```

Responses are stateless. For streaming, take `event.response.id` from a response
lifecycle event. Use a Gateway receipt and leave E2EE off. OHTTP is available.
[Responses example](../../examples/example-py/responses.py)

### Messages

`POST /v1/messages` · `MessagesCreateParams`

```python
message = await client.messages.create(model=model, messages=messages, max_tokens=128)
await client.verify_response(message.id)
```

For streaming, use `message_start.message.id`. Messages use Gateway receipts.
Leave E2EE off. OHTTP is available.
[Messages example](../../examples/example-py/messages.py)

### System One

`POST /v1/systemone` · `SystemOneParams`

```python
from nearai_inference_sdk import typesafe

decision = await client.system_one(**request, retry=typesafe.RetryPolicy(max_retries=1))
await client.verify_response(decision.decision_id)
```

Pass `model`, `state`, `questions` and optional image `assets`. Read answers
from `decision.answers`. For a custom `response_model`, subclass
`SystemOneDecision` to retain `decision_id`. Pass a TypeSafe `RetryPolicy`
to override the retry count and HTTP statuses for one decision.
System One requires a non-streaming request with E2EE and OHTTP disabled.
[System One example](../../examples/example-py/systemone.py) ·
[TypeSafe SDK](./verification-guide.md#use-the-official-typesafe-sdk)

## Client options

`InferenceClient` accepts all settings below. Standalone `VerifyDeploymentOptions`
omits `e2ee` and `e2ee_version`. Set encryption when sending the request.

| Option | Behavior |
| --- | --- |
| `api_key`, `headers` | An optional API key takes precedence over an Authorization header. Deployment verification uses it for model metadata and model reports. Gateway attestation omits authentication headers. |
| `base_url` | Defaults to `https://cloud-api.near.ai/v1`. |
| `max_retries` | Extra attempts per Cloud API request. Defaults to `0`. |
| `signing_algo` | Defaults to `'ed25519'`. Also accepts `'ecdsa'`, `'ml-dsa-65'` and `'ml-dsa-87'`. |
| `e2ee`, `e2ee_version` | Off by default. Version 4 encrypts the full payload for Chat, Embeddings and image generation. Only Chat supports version 3. |
| `model_key_mode` | `'ephemeral'` requires model evidence and selects a process key. Inference with that key requires E2EE v4 and a model signature. Classical ephemeral keys support Chat only. |
| `ohttp` | Off by default. Deployment verification checks the Gateway's OHTTP key and requires Ed25519. The client also encapsulates supported inference requests. |
| `gateway_verification`, `model_verification` | Set policies and verifiers with `GatewayVerificationOptions` and `ModelVerificationOptions`. Gateway TLS binding defaults to enabled. |
| `golden_measurements` | Off by default. Use `True` for the signed production catalog or pass a `GoldenMeasurementsVerifier`. Requires model evidence. |
| `gateway_verification.policy.deployment` | Receives the verified Gateway deployment before model lookup. |
| `model_verification.policy.deployment` | Receives the requested model ID and each verified model deployment. Requires model evidence. |

OpenAI and Anthropic include headers from `OPENAI_CUSTOM_HEADERS` and
`ANTHROPIC_CUSTOM_HEADERS` in requests to the Gateway. Set Gateway credentials
with `api_key` or client `headers`.

`client.with_options(max_retries=n)` overrides inference retries for those calls.
The client's setting still governs shared deployment checks and signature lookups.
See [retry behavior](./verification-guide.md#signature-lookup-access-and-retries).

## Deployments and receipts

`await client.verify_deployment(model)` checks the deployment without sending a
prompt. For a one-time check, use
`await verify_deployment(model, options=VerifyDeploymentOptions(...))`.
Both return `gateway`, `models`, `verified_at` in Unix milliseconds and optional
`golden_measurements`. The result also includes the selected `model_key` when
one is available and the authenticated `ohttp_key_config` when OHTTP is enabled.
For a Gateway-only deployment, `models` is empty and `model_key` is `None`.
Each attestation includes its decoded `report`.

| Client setting | Default | Effect of `0` |
| --- | --- | --- |
| `attestation_cache_time_to_live_ms` | One hour per model | Verify again on each request. |
| `response_cache_time_to_live_ms` | One hour from response completion | Disable client receipt retention. |

Pass `force_refresh=True` to refresh the model's reports and the built-in
verifier's online Golden catalog. [Cache behavior](./verification-guide.md#cache-deployment-verification)

After reading the response, verify its signed bytes by ID with
`await client.verify_response(id)` or use the [standalone receipt](#standalone-inference).
Both results contain `id`, `signature` and `signature_kind`.

- `provider_tee` returns `attestations` with the matching verified model reports.
- `gateway` returns `attestation` with the verified Gateway report.

A model signature requires a verified report for the signer. With a standalone
key pin, only reports matching the key, algorithm and mode qualify. Ephemeral
Chat requires a model signature. Responses and Messages require a Gateway
signature.

`client.clear_response_cache()` discards retained responses. An unrecorded,
cleared or expired ID raises `api.completion_not_found`.

By default, `verify_response(receipt, ...)` looks up the signature on each call. For
[offline verification](../../examples/example-py/verify_offline.py), pass
a saved signature or fetch it separately. With `signature` set, `verify_response`
never makes a network request.

```python
from nearai_inference_sdk import fetch_completion_signature

signature = await fetch_completion_signature(
    receipt.id, signing_algo=gateway.signer.signing_algo, api_key=api_key
)
await verify_response(receipt, gateway=gateway, models=models, signature=signature)
```

## Manual verification

Use the same `signing_algo` for reports and signature lookups. Model report
queries also accept `signing_address` and `key_mode='ephemeral'`.

| Task | Function |
| --- | --- |
| Fetch the Gateway report and client binding | `fetch_gateway_attestation()` |
| Fetch model reports and their shared client binding | `fetch_model_attestations(model)` |
| Collect verification materials | `fetch_gateway_collateral(report, binding)` or `fetch_model_collateral(report, binding)` |
| Authenticate a report | `verify_gateway_attestation(report, binding)` or `verify_model_attestation(report, binding)` |
| Fetch a fixed Golden catalog | `fetch_golden_measurements_catalog(gateway, models)` |
| Check a signed catalog | `verify_golden_measurements(gateway, models, catalog=catalog)` |
| Look up the response signature | `fetch_completion_signature(completion_id, api_key=api_key)` |
| Find all reports for the model signer | `find_model_attestations_for_signature(models, signature)` |
| Verify the exact signed bytes | `verify_model_response(request_body, response_body, signature, attestation)` or `verify_gateway_response(...)` |

To filter TCB statuses, set `accepted_tcb_statuses` on `GatewayAttestationPolicy`
or `ModelAttestationPolicy`. The model policy also accepts `gpu_evidence='required'`.

Await fetches and attestation checks. Signer matching, `verify_model_response`
and `verify_gateway_response` are synchronous. Pass the verified attestation
and the original request and response bytes to the verifier.
[Manual workflow](./verification-guide.md#verify-gateway-requests-manually)

Model report and signature requests accept `base_url`, `api_key`, `headers`,
`http_client` and `max_retries`. The caller owns any supplied HTTPX client.
Gateway reports accept `base_url`, `headers`, `max_retries`, `signing_algo`
and `include_spki_fingerprint`. They omit authentication headers.

### Golden Measurements

`await verify_golden_measurements(gateway, models)` checks the [signed catalog](../../GOLDEN_MEASUREMENTS.md).
Supply at least one verified model report. Pass either `verifier=` to reuse a
verifier or `catalog=` to check a fixed snapshot.

`fetch_golden_measurements_catalog` authenticates the signed catalog and
downloads the active Compose files referenced by the verified reports.
Call `verify_golden_measurements` with that catalog to check the deployment offline.

```python
from nearai_inference_sdk import (
    fetch_golden_measurements_catalog,
    verify_golden_measurements,
)

catalog = await fetch_golden_measurements_catalog(gateway, models)
await verify_golden_measurements(gateway, models, catalog=catalog)
```

To save or transfer the original bytes, export `GoldenMeasurementsMaterials`.
On the receiving side, authenticate them again with `from_signed`.

```python
from nearai_inference_sdk import GoldenMeasurementsCatalog

files = catalog.export_materials()
restored = GoldenMeasurementsCatalog.from_signed(
    files.catalog_json, files.signature_bundle, compose_files=files.compose_files
)
await verify_golden_measurements(gateway, models, catalog=restored)
```

For another publisher, supply `url` and `certificate_identity` to the download
helper and the same trusted identity to `from_signed`. Keep the original bytes.
A custom verifier receives `(gateway, models, *, force_refresh, is_retry)`
and returns a `GoldenMeasurementsResult` synchronously or asynchronously.
Forward both flags if you wrap the built-in verifier.

### Verify an attestation with caller-supplied collateral

Use `pccs_url` for Intel TDX and `kds_url` for AMD SEV-SNP. Model downloads
also accept `nras_url` and `jwks_url` for NVIDIA. For offline checks, pass
`collateral=` with the original report and binding. Omit custom CPU and GPU
verifiers. Inspect `deployment` on the result. Single-report checks reject
`policy.deployment`.

`parse_model_collateral_params(report)` reads lookup parameters for the model
and its Compose Manager. `parse_model_cpu_collateral_params(report)` reads only
model CPU parameters. Neither helper authenticates evidence or uses the network.
[Model example](../../examples/example-py/verify_model_attestation.py) ·
[Offline verification](../../examples/example-py/verify_offline.py)

## Encryption and transport

Use `await prepare_e2ee_chat_request(request, model_key)` for Chat or
`await prepare_e2ee_v4_request(request, model_key)` for any supported v4 endpoint.
Both accept a classical `ModelKey` or a `PqModelKey` and return a
`PreparedE2eeRequest` with an encrypted HTTPX `request` and its matching
`decrypt_response` callable. For manual ML-DSA verification, pass
`endpoint_path` and `request_nonce` from the prepared request to
`verify_model_response` with the original encrypted bytes. For a plaintext
ML-DSA response, pass the lookup ID as `response_id` to `verify_gateway_response`.

- `verify_ohttp_key_config` authenticates the Gateway key configuration. Pass the returned bytes to `create_ohttp_client`.
- `create_pinned_tls_client` creates an HTTPS client pinned to one or more verified TLS public key fingerprints.

## Errors

`ApiError` covers request, retrieval and response-format failures.
`VerificationError` covers rejected evidence, signatures and policies. Branch on
`failure.code` and inspect `failure.details` when present. For deployment
callback failures, `policy.deployment_rejected` retains the original error in `cause`.

`get_sdk_error(error)` finds an SDK error inside a provider exception.
A failed deployment check may expose accepted reports in `partial_result`.
`to_dict()` omits those reports. [Failure example](./verification-guide.md#handle-errors)

## Migration

Use OpenAI 3.x and Anthropic 2.x. Pass `http_client=client.httpx2_client` to
`AsyncOpenAI` and `AsyncAnthropic`. Use `client.http_client` for integrations
that accept HTTPX.

- [Embeddings](#embeddings) and [image generation](#image-generation) require
  a receipt ID. Use `result.id` for every signing algorithm.
- Replace `await client.verify(model)` with `await client.verify_deployment(model)`.
  For individual reports and signatures, replace `AttestationClient` with
  the [standalone functions](#manual-verification).
- For Gateway checks, replace `AttestationPolicy` with `GatewayAttestationPolicy`
  and `AttestationVerifiers` with `GatewayAttestationVerifiers`.
- Move `deployment_policy` to `model_verification.policy.deployment`. Move
  `verifiers.deployment` to the corresponding [deployment policy](./verification-guide.md#set-deployment-policy).
  The model callback receives the requested model ID before the deployment.
  If both checks are configured, the legacy check runs first.
- For manual encryption, replace `E2eeModelKey` with `ModelKey` for Ed25519
  or ECDSA. For ML-DSA, use the `PqModelKey` returned in `deployment.model_key`.
  It includes the X-Wing key and `model_key_id`. Replace
  `PreparedE2eeChatRequest` with `PreparedE2eeRequest`.
