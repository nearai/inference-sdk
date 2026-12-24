# SDK architecture

`InferenceClient` checks the deployment before inference and keeps the
evidence you need to verify the response. The branches show how you can
combine standalone functions to do the same work, down to fetching
verification materials and checking them locally.

```mermaid
flowchart LR
    Client["InferenceClient"]
    Client --> Deployment["verifyDeployment"]
    Client --> Inference["Standalone inference"]
    Client --> Response["verifyResponse"]

    Deployment --> Gateway["verifyGatewayAttestation"]
    Deployment --> Model["verifyModelAttestation"]
    Deployment -. optional .-> Golden["verifyGoldenMeasurements"]

    Gateway --> GFetch["fetchGatewayAttestation<br/>fetchGatewayCollateral"]
    Gateway --> GVerify["Local verification"]

    Model --> MFetch["fetchModelAttestations<br/>fetchModelCollateral"]
    Model --> MVerify["Local verification"]

    Golden --> GoldenFetch["fetchGoldenMeasurementsMaterials"]
    Golden --> GoldenVerify["Local verification"]

    Response --> Signature["fetchCompletionSignature"]
    Response --> RVerify["verifyGatewayResponse<br/>verifyModelResponse"]
```

## One Chat request

`verifyDeployment` checks the Gateway and, where supported, the model.
The model key pins routing for the request. The verified reports identify
the signers you can trust for the response.

With a client, verify the response by ID. For a stream, read it to the end
first, even if the ID appears in the first chunk.

```ts
const reply = await client.chat.completions.create(body);
await client.verifyResponse(reply.id);
```

Standalone inference skips the deployment check. You can run it once,
then pass a fresh receipt for each request.

```ts
const { gateway, models, modelKey } = await verifyDeployment(body.model);
const receipt = createResponseReceipt();
await createChatCompletion(body, { apiKey, modelKey, receipt });
await verifyResponse(receipt, { apiKey, gateway, models });
```

The [standalone Chat example](./examples/example-js/chat-completions-standalone.ts)
reuses the pinned Gateway connection and model key across two requests.
Each receipt records the bytes of one exchange.

## Online and offline verification

`verifyDeployment` runs online. The built-in verifiers fetch the materials
they need. For [offline verification](./examples/README.md#offline-verification),
collect the inputs for each check separately.

| Check | Collect online | Verify locally |
| --- | --- | --- |
| Attestation | Gateway and model reports with their client bindings and hardware collateral | Check each report against its original binding and collateral. |
| [Golden Measurements](./GOLDEN_MEASUREMENTS.md) (optional) | Catalog, signature bundle and Compose files selected by the verified reports | Authenticate the catalog and check both Gateway and model evidence against it. |
| Response | Signature for the receipt ID | Verify the recorded bytes against the signature and the attested signer. |

Standalone `verifyResponse` looks up the signature unless you supply it.
Repeating the lookup never resends the prompt.

## State and caching

| Owner | What it keeps |
| --- | --- |
| Client | A verified session per model and receipts indexed by response ID. |
| Built-in hardware verifier | Reusable Intel, AMD or NVIDIA verification material. |
| Built-in Golden verifier | The signed catalog and its Compose files. Refreshing the catalog clears those files. |

[Sharing verifier instances](./examples/example-js/cache-reuse.ts) lets
independent clients and standalone calls reuse materials. Each client keeps
its own sessions and receipts. With Golden enabled, the client checks the
reports against the catalog on every request, even when it reuses a session.

## Across languages

Each endpoint defines which signers it accepts. For example, Chat can
accept a Gateway or model signature, while Messages requires a Gateway
signature. TypeScript, Python, Go and Rust apply the same rules to client
and standalone requests.
