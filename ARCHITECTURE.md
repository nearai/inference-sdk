# SDK architecture

`InferenceClient` checks the deployment before inference and keeps the
evidence you need to verify the response. You can also combine standalone
functions to run each step yourself.

## Client and standalone functions

Each branch maps a client operation to the standalone functions you can
use in its place. Follow a verification branch to see which materials
you can fetch separately and check locally.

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

    classDef default fill:#E7F4FF,stroke:#70A9DE,color:#155A9F
    style Client fill:#3657AA,stroke:#294898,color:#FFFFFF
    style GVerify fill:#F3F1FC,stroke:#B8ABDE,color:#58408C
    style MVerify fill:#F3F1FC,stroke:#B8ABDE,color:#58408C
    style GoldenVerify fill:#F3F1FC,stroke:#B8ABDE,color:#58408C
```

## One Chat request

The arrows show how data flows through a Chat request. The model key
pins the route for inference. The SDK uses the receipt ID to fetch the
signature and the verified attestations to check who signed the response.

```mermaid
flowchart LR
    D("verifyDeployment"):::entry -->|model key| I("createChatCompletion"):::entry
    I -->|receipt id| V("verifyResponse"):::entry
    D -->|verified attestations| V

    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

With a client, verify the response by ID. For a stream, read it to the end
first, even if the ID appears in the first chunk.

```ts
const reply = await client.chat.completions.create(body);
await client.verifyResponse(reply.id);
```

Standalone inference skips the deployment check. You can verify the
deployment once, then pass a fresh receipt for each request.

```ts
const { gateway, models, modelKey } = await verifyDeployment(body.model);
const receipt = createResponseReceipt();
await createChatCompletion(body, { apiKey, modelKey, receipt });
await verifyResponse(receipt, { apiKey, gateway, models });
```

The [standalone Chat example](./examples/example-js/chat-completions-standalone.ts)
uses the same deployment for a regular request and a streaming request.

The next three diagrams expand each step for a model that supports
attestation. Solid arrows show data flow. Dashed arrows show how an
operation breaks down into standalone functions.

### Deployment

`verifyDeployment` checks the Gateway and each model attestation, then
selects a model key for routing. With Golden Measurements enabled, the
Gateway and model attestations must also match the signed catalog.

```mermaid
flowchart TB
    D("verifyDeployment"):::entry -.-> GA("fetchGatewayAttestation"):::fn
    D -.-> MA("fetchModelAttestations"):::fn
    GA --> GC("fetchGatewayCollateral"):::fn
    MA --> MC("fetchModelCollateral"):::fn
    GC --> GV("verifyGatewayAttestation"):::fn
    MC --> MV("verifyModelAttestation"):::fn
    GV --> G["VerifiedGatewayAttestation"]:::data
    MV --> M["VerifiedModelAttestation[]"]:::data
    G --> E["DeploymentEvidence"]:::data
    M --> E
    E -->|Golden enabled| F("fetchGoldenMeasurementsMaterials"):::fn
    F --> C("GoldenMeasurementsCatalog.fromSigned"):::fn
    C --> V("verifyGoldenMeasurements"):::fn
    V --> A["AttestationVerificationResult"]:::data
    E --> A
    M -->|model key| A

    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

### Inference

`createChatCompletion` records the response ID and the exact request and
response bytes in the receipt you pass in.

```mermaid
flowchart TB
    New("createResponseReceipt"):::fn --> R["ResponseReceipt"]:::data
    A["AttestationVerificationResult"]:::data -->|model key| Chat("createChatCompletion"):::entry
    Body["ChatCompletionsCreateParams"]:::data --> Chat
    R --> Chat
    Chat --> C["ChatCompletion"]:::data
    Chat --> S["ChatCompletionsStream"]:::data

    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

### Response

Pass the full receipt to `verifyResponse`. It uses the receipt ID to fetch
the signature unless you supply one. After checking the signature against
the Gateway or model attestation, `verifyResponse` returns the corresponding
verification result.

```mermaid
flowchart TB
    R["ResponseReceipt"]:::data -->|receipt id| Fetch("fetchCompletionSignature"):::fn
    Fetch --> S["CompletionSignature"]:::data
    S --> V("verifyResponse"):::entry
    R --> V
    A["AttestationVerificationResult"]:::data -->|verified attestations| V
    subgraph G[" "]
        VG("verifyGatewayResponse"):::fn
        GR["VerifiedGatewayCompletionResult"]:::data
    end
    subgraph M[" "]
        VM("verifyModelResponse"):::fn
        MR["VerifiedModelCompletionResult"]:::data
    end
    V -.->|gateway signature| VG
    VG --> GR
    V -.->|model signature| VM
    VM --> MR
    style G fill:none,stroke:#A2AEBD,stroke-dasharray:4 3
    style M fill:none,stroke:#A2AEBD,stroke-dasharray:4 3

    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

## Online and offline verification

`verifyDeployment` runs online. The built-in verifiers fetch the materials
they need. For [offline verification](./examples/README.md#offline-verification),
collect the inputs for each check separately.

| Check | Collect online | Verify locally |
| --- | --- | --- |
| Attestation | Gateway and model reports with their client bindings and hardware collateral | Check each report against its original binding and collateral. |
| [Golden Measurements](./GOLDEN_MEASUREMENTS.md) (optional) | Catalog, signature bundle and Compose files selected by the verified reports | Authenticate the catalog and check both Gateway and model evidence against it. |
| Response | Signature for the receipt ID | Verify the recorded bytes against the signature and the attested signer. |

Repeating a signature lookup never resends the prompt.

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
