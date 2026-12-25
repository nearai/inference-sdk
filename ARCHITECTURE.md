# SDK architecture

The client checks the deployment before inference and keeps the evidence
you need to verify the response. You can also combine standalone functions
to run each step yourself.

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

    Golden --> GoldenFetch["fetchGoldenMeasurementsCatalog"]
    Golden --> GoldenVerify["Local verification"]

    Response --> Signature["fetchCompletionSignature"]
    Response --> RVerify["Local verification"]

    classDef default fill:#E7F4FF,stroke:#70A9DE,color:#155A9F
    style Client fill:#3657AA,stroke:#294898,color:#FFFFFF
    style GVerify fill:#F3F1FC,stroke:#B8ABDE,color:#58408C
    style MVerify fill:#F3F1FC,stroke:#B8ABDE,color:#58408C
    style GoldenVerify fill:#F3F1FC,stroke:#B8ABDE,color:#58408C
    style RVerify fill:#F3F1FC,stroke:#B8ABDE,color:#58408C
```

## One Chat request

The model key pins the route for inference. To verify the response, the
SDK uses the receipt to check what was signed and the attestations to
check who signed it.

```mermaid
flowchart LR
    D("verifyDeployment"):::entry -->|model key| I("createChatCompletion"):::entry
    I -->|filled receipt| V("verifyResponse"):::entry
    D -->|verified attestations| V

    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

The client saves the receipt, so you can verify a response by ID. With
[standalone Chat](./examples/example-js/chat-completions-standalone.ts),
you verify the deployment separately and supply a fresh receipt for each
request.

The next three diagrams expand each step for a model that supports
attestation. Solid arrows show data flow. Dashed arrows show how an
operation breaks down into standalone functions.

### Deployment

Deployment verification checks the Gateway and each model attestation,
then selects a model key for routing. With Golden Measurements enabled,
the attestations must also match the signed catalog.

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
    E -->|Golden enabled| F("fetchGoldenMeasurementsCatalog"):::fn
    F --> C["GoldenMeasurementsCatalog"]:::data
    C --> V("verifyGoldenMeasurements"):::fn
    V --> A["AttestationVerificationResult"]:::data
    E --> A
    M -->|model key| A

    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

### Inference

The SDK fills the receipt you supply with the response ID and the exact
request and response bytes. Read a stream to the end before verification,
even if the ID appears in the first chunk.

```mermaid
flowchart TB
    New("createResponseReceipt"):::fn --> R["ResponseReceipt"]:::data
    A["AttestationVerificationResult"]:::data -->|model key| Chat("createChatCompletion"):::entry
    Body["ChatCompletionsCreateParams"]:::data --> Chat
    R --> Chat
    Chat -->|fills| R
    Chat --> C["ChatCompletion"]:::data
    Chat --> S["ChatCompletionsStream"]:::data

    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

### Response

Use the same receipt to verify the response. The SDK fetches the signature
by receipt ID unless you supply one. It checks the signature against the
recorded bytes using the attested signing key. The result identifies the
signer as the Gateway or the model.

```mermaid
flowchart TB
    R["ResponseReceipt"]:::data -->|receipt id| Fetch("fetchCompletionSignature"):::fn
    Fetch --> S["CompletionSignature"]:::data
    S --> V("verifyResponse"):::entry
    R -->|request and response bytes| V
    A["AttestationVerificationResult"]:::data -->|verified attestations| V
    V -.->|gateway signature| VG("verifyGatewayResponse"):::fn
    V -.->|model signature| VM("verifyModelResponse"):::fn
    VG --> Result["VerifiedCompletionResult"]:::data
    VM --> Result

    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

## Routing and signatures

A routing pin asks the Gateway to use a replica with the specified model
key. With Ed25519 and ECDSA, the endpoint determines whose signature the
SDK accepts. Responses can pin a model key and still require a Gateway signature.

| Endpoint | Supports a model key pin | Model E2EE | Accepted signer |
| --- | --- | --- | --- |
| Chat Completions | Yes | v4 or v3 | Gateway or model |
| Embeddings | Yes | v4 with the default key | Gateway or model |
| Responses | Yes | No | Gateway |
| Messages | No | No | Gateway |
| System One | Yes | No | Gateway or model |

A model signature requires a matching verified report. Chat with an
ephemeral key requires v4 and a signature from the selected model.
If the service rejects the key, a client can select another verified key
on retry. Standalone calls keep the key you supplied.

With [ML-DSA](./docs/post-quantum.md), the Gateway signs plaintext requests.
For E2EE v4, the client pins the selected replica’s signing and encryption
keys together. Only that replica can sign the encrypted exchange. A rejected
key is replaced on the next call.

## Online and offline verification

The built-in verifiers fetch the materials they need during deployment
verification. For [offline verification](./examples/README.md#offline-verification),
collect the inputs for each check separately.

| Check | Collect online | Verify locally |
| --- | --- | --- |
| Attestation | Gateway and model reports with their client bindings and hardware collateral | Check each report against its original binding and collateral. |
| [Golden Measurements](./GOLDEN_MEASUREMENTS.md) (optional) | Authenticated catalog and required Compose files | Check the Gateway and model reports against the catalog. |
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
