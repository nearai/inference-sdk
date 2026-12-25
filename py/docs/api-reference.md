# Python SDK API reference

`InferenceClient` verifies Gateway and model deployments before sending inference requests.

[Chat Completions](#chat-completions) · [Embeddings](#embeddings) · [Image generation](#image-generation) · [Responses](#responses) · [Messages](#messages) · [System One](#system-one)

## Client setup

```python
from nearai_inference_sdk import InferenceClient

client = InferenceClient(api_key=api_key)
```

Use the client as an async context manager or call `await client.aclose()` after
receipt verification. Use `client.http_client` for
external SDKs that accept HTTPX, or `client.httpx2_client` for HTTPX2. Install
`httpx2` to use that adapter. `await client.send(request)` accepts an `httpx.Request`.

Import request, response and stream types from the SDK root. Use `openai`,
`ant` and `typesafe` for nested types.

## Chat Completions

`POST /v1/chat/completions`

```python
completion = await client.chat.completions.create(model=model, messages=messages)
await client.verify_response(completion.id)
```

Chat supports OpenAI messages, streaming, and optional E2EE to a
verified model key. With `stream=True`, take the ID from a completion chunk.
[Chat example](../../examples/example-py/gateway/chat_completions.py)

## Embeddings

`POST /v1/embeddings` · `EmbeddingCreateParams` → `CreateEmbeddingResponse` or `Base64EmbeddingResponse`

Use E2EE v4 with ML-DSA-65 to verify a model receipt. Plaintext ML-DSA verifies
a Gateway receipt. Ed25519 and ECDSA receipt lookups can return HTTP 404
even when the response includes an ID.
Install the [Python `pq` extra](../../docs/post-quantum.md) for ML-DSA.

```python
async with InferenceClient(
    api_key=api_key, e2ee=True, signing_algo='ml-dsa-65'
) as client:
    result = await client.embeddings.create(model=model, input=['hello', 'world'])
    if result.id:
        await client.verify_response(result.id)
    vector = result.data[0].embedding
```

For plaintext ML-DSA, the SDK takes `result.id` from the `Inference-Id`
header. Encrypted requests use the ID from the decrypted response. Set
`encoding_format='base64'` to receive encoded vectors.

[Embeddings example](../../examples/example-py/gateway/embeddings.py)

## Image generation

`POST /v1/images/generations` · `ImageGenerateParams` → `ImagesResponse`

Use E2EE v4 to verify a model receipt. For plaintext requests, the Gateway
can fill in omitted fields before the model signs the request. When the
signed bytes differ, verification fails with `signature.payload_mismatch`.

```python
async with InferenceClient(api_key=api_key, e2ee=True) as client:
    result = await client.images.generate(
        model='black-forest-labs/FLUX.2-klein-4B',
        prompt='A small sailboat on a calm lake',
    )
    if result.id:
        await client.verify_response(result.id)
```

Each image contains a URL or base64 data. Generation does not stream.
For plaintext ML-DSA, the SDK takes `result.id` from the `Inference-Id`
header. Encrypted requests use the ID from the decrypted response.

[Image generation example](../../examples/example-py/gateway/image_generation.py)

## Responses

`POST /v1/responses`

```python
response = await client.responses.create(model=model, input=prompt, store=False)
await client.verify_response(response.id)
```

Creates a stateless OpenAI Response with a Gateway receipt. For streaming, use
`event.response.id` from a response lifecycle event. Keep `e2ee` off. OHTTP is
available. [Responses example](../../examples/example-py/gateway/responses.py)

## Messages

`POST /v1/messages`

```python
message = await client.messages.create(model=model, messages=messages, max_tokens=128)
await client.verify_response(message.id)
```

Creates an Anthropic Message with a Gateway receipt. For streaming, use
`message_start.message.id`. Keep `e2ee` off. OHTTP is available.
[Messages example](../../examples/example-py/gateway/messages.py)

## System One

`POST /v1/systemone`

```python
from nearai_inference_sdk import typesafe

decision = await client.system_one(**request, retry=typesafe.RetryPolicy(max_retries=1))
await client.verify_response(decision.decision_id)
```

Disable E2EE and OHTTP. Streaming is unsupported. Read answers from
`decision.answers`. Each named `noul`, `choice`, `score`, or `box` question requires
`instructions` (a string, object or array). Use `assets` for PNG or JPEG images.

Use `extra_headers` for per-call headers. The transport reads only `max_retries`
from `RetryPolicy`. To expose the receipt ID on a custom `response_model`,
subclass `SystemOneDecision`.
[Request and answer types](../src/nearai_inference_sdk/types/systemone.py) · [System One example](../../examples/example-py/gateway/systemone.py) · [TypeSafe SDK integration](./verification-guide.md#use-the-official-typesafe-sdk)

## Client options

| Option | Use |
| --- | --- |
| `max_retries` | Extra inference attempts (default `0`). Override with `client.with_options(max_retries=n)`. |
| `api_key`, `headers` | Bearer credential and additional request headers. |
| `base_url` | API root. Defaults to `https://cloud-api.near.ai/v1`. |
| `signing_algo` | Defaults to `'ed25519'`. Also accepts `'ecdsa'`, `'ml-dsa-65'` and `'ml-dsa-87'`. With ML-DSA and E2EE v4, the client verifies the Gateway and model separately using the selected algorithm. The model signs the response. With plaintext ML-DSA requests, the Gateway signs the response. |
| `e2ee`, `e2ee_version` | E2EE is off by default. Version 4 encrypts the full Chat, Embeddings, or image generation payload. Only Chat supports v3 field encryption. |
| `ohttp` | Encrypt supported HTTP exchanges to the Gateway. Defaults to `False` and requires Ed25519. |
| `attestation_cache_time_to_live_ms` | How long verified deployments can be reused. Defaults to one hour. Set to `0` to verify each request. |
| `response_cache_time_to_live_ms` | How long a completed response can be verified. Defaults to one hour. Set to `0` to disable retention. |
| `gateway_verification`, `model_verification` | Set attestation policies and quote, deployment, or GPU verifiers. |
| `deployment_policy` | Check the requested model and its measured deployment. Raise an exception to reject it. |

Gateway TLS binding is enabled by default. For a proxy that terminates TLS or
an HTTP endpoint, use `GatewayVerificationOptions(include_spki_fingerprint=False)`.
[Client option types](../src/nearai_inference_sdk/types/inference_client.py) · [Verification guide](./verification-guide.md)

## Deployments and receipts

**Before inference.** `await client.verify(model)` returns `gateway`, `models`,
and `verified_at`. Models without NEAR model attestation use Gateway-only
verification by default. Model E2EE and model deployment
policies require verified model evidence.
The verified Gateway and model attestations expose their original decoded
reports in `report`.
Pass `force_refresh=True` to refresh the model's cached reports.

**After inference.** `await client.verify_response(id)` verifies the signature
over the original request and response bytes. Read JSON responses before verification.
For streams, you can verify as soon as the terminal event arrives. Chat ends with
`[DONE]`, Messages with `message_stop`, and Responses with `response.completed`,
`response.incomplete`, `response.failed`, or `[DONE]`. Chat and Responses also
accept EOF after a valid response ID. The signature covers any trailing bytes.

The result contains `id`, `signature`, and `signature_kind`.

- `provider_tee` — `attestations` contains every verified report sharing the selected model signer. The deprecated `attestation` holds the report used to select the request key.
- `gateway` — `attestation` contains the verified Gateway report.

Use `client.clear_response_cache()` to discard retained responses.

## Standalone verification

Create `evidence = AttestationClient(api_key=api_key)` to manage evidence and signed bytes yourself. Use the same signing algorithm for evidence and signature lookups.

1. `await evidence.fetch_model_metadata(model)` reports attestation support. Await `evidence.fetch_gateway_attestation()` for the Gateway report and `evidence.fetch_model_attestations(model)` for model reports. Each result includes its `client_binding`. Model lookups accept `signing_algo` and `signing_address` filters.
2. Pass each report and its matching `client_binding` to `await verify_gateway_attestation(...)` or `await verify_model_attestation(...)`. Verified evidence includes the signer, TCB status, and measured deployment.
3. After inference, call `await evidence.fetch_completion_signature(completion_id, signing_algo=algo)`. For `provider_tee`, `find_model_attestations_for_signature` selects verified reports with the same signing algorithm and address. The deprecated `find_model_attestation_for_signature` returns the first match.
4. Use `verify_model_response` or `verify_gateway_response` with the request bytes, response bytes, signature, and corresponding verified attestation. These functions are synchronous and raise on verification failure. For E2EE, supply the encrypted wire bytes.

Signature lookup requires a bearer credential with access to the completion.
The default transport rejects redirects for metadata, attestation, and signature requests.
[Manual workflow](./verification-guide.md#standalone-workflow) · [Verification types](../src/nearai_inference_sdk/types/verification.py)

Configure `verifiers.cpu.intel` with `create_default_intel_cpu_verifier(pccs_url=...)`,
`verifiers.cpu.amd` with `create_default_amd_cpu_verifier(kds_url=...)`,
and `verifiers.gpu.nvidia` with `create_default_nvidia_gpu_verifier(nras_url=..., jwks_url=...)`.
Each omitted verifier uses the SDK default. See the
[configuration and migration example](./verification-guide.md#configure-attestation-service-urls).

### Verify an attestation with caller-supplied collateral

Pass the report and its matching client binding to `verify_model_attestation`
or `verify_gateway_attestation`. Use the nonce from your request and, for TLS-bound
reports, the peer SPKI fingerprint you observed.

By default, the SDK fetches the collateral it needs. To supply it yourself,
pass `collateral=ModelCollateral(cpu=cpu, gpu=gpu, compose_manager=manager)` for a model or `collateral=GatewayCollateral(cpu=cpu)` for the Gateway.
When you supply collateral, verification fails if a required input is missing
or incompatible. The SDK will not fetch a replacement.
Omit `collateral` when configuring a CPU or GPU verifier. You can still supply a
`deployment` callback with offline collateral.

See the [model attestation example](../../examples/example-py/gateway/verify_model_attestation.py).

Use `parse_model_collateral_params(report)` to get separate lookup parameters for the model and any Compose Manager. Use `parse_model_cpu_collateral_params(report)` to skip the manager quote. Both helpers read unverified evidence without making network requests.

- **Intel TDX** — For quotes with an embedded PCK chain, the helper returns the FMSPC and CA type. Keep the original PCS response bodies and issuer-chain headers. If the quote omits the chain, supply the PCK certificate separately.
- **AMD SEV-SNP** — For model reports, supply `AmdSnpCollateral` with `kind='amd'`. Always include the CRL. Add the VCEK and signing chain only when the report lacks certificates. Use the raw response bytes from the returned AMD KDS paths.
- **NVIDIA** — Keep each NRAS request body with its signed verdict because reports can share a nonce. Supply independently trusted public keys. The SDK checks the signature, issuer, validity period, nonce and verdict. Successful verification returns `verified` and satisfies `gpu_evidence='required'`.
- **Compose Manager** — The report already contains the manager’s quote and action log. Use `compose_manager_attestation.intel_quote` to select its TDX collateral. Omitting `compose_manager` skips this check even when the report includes the evidence. If you require it, check `verified.deployment.compose_manager`.

## Encryption and transport

- `await prepare_e2ee_chat_request(request, model_key)` returns the encrypted `request` and its matching `decrypt_response` method.
- `prepare_e2ee_v4_request` encrypts the full JSON payload for Chat, text completions, embeddings, rerank, score, and image generation.
- `verify_ohttp_key_config` authenticates the Gateway key configuration. Pass the resulting bytes to `create_ohttp_client` to create an OHTTP transport.
- `create_pinned_tls_client` creates an HTTPS client pinned to one or more verified SPKI fingerprints.

### Standalone ML-DSA receipts

Select `ml-dsa-65` or `ml-dsa-87` when fetching model evidence. The SDK
requests ephemeral keys automatically. Take both the signing public key
and the X-Wing encryption public key from the same verified model report.
Use v4 for ML-DSA. V3 supports only Ed25519 and ECDSA.

Install the `pq` extra. Pass the verified keys to `prepare_e2ee_chat_request`
or `prepare_e2ee_v4_request`.

```python
model_key = E2eeModelKey(
    signing_algo=verified.signer.signing_algo,
    public_key=verified.signing_public_key,
    encryption_public_key=verified.report.encryption_public_key,
)
prepared = await prepare_e2ee_v4_request(request, model_key)
```

After consuming the response and fetching its signature, verify the original
encrypted bytes with the endpoint and nonce from the prepared request.

```python
verify_model_response(
    request_body,
    response_body,
    signature,
    verified,
    endpoint_path=prepared.endpoint_path,
    request_nonce=prepared.request_nonce,
)
```

## Image build provenance

`verify_deployment_image_provenance` checks the digest-pinned images in a verified
`app_compose` against the required `image_policies`. Each policy identifies a build
repository and workflow and can restrict its source ref, commit, or signing identity.

`verify_compose_manager_deployment_image_provenance` checks images from the
recorded Compose file and the Compose Manager startup image. Pass the measured
`deployment`, `image_policies`, and `compose_manager_image_policy`. Use `compose_file`
to select a specific file and `compose_repository` to select its repository.

For a single digest, `fetch_image_provenance` retrieves the Sigstore bundles and
`verify_image_provenance` returns the verified build identity. Use `github_token`
for GitHub or `github_api_url` for a compatible backend.
[Provenance options](../src/nearai_inference_sdk/types/provenance.py) · [Compose Manager example](./verification-guide.md#model-images-deployed-by-compose-manager)

## Errors

`ApiError` reports request or retrieval failures. `VerificationError` reports
rejected evidence or signatures. Use `failure.code` to identify the failure
and `retryable` to decide whether to try the operation again.
`get_sdk_error(error)` extracts an SDK error wrapped by OpenAI or Anthropic.
