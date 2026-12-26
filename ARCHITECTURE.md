# SDK architecture

Use [`InferenceClient`](./examples/example-js/chat-completions.ts) to verify
deployments automatically and check individual responses by ID. Standalone
functions let you choose when to verify a deployment and which requests
to record.

## Client and standalone functions

In a chat app, reuse one client across messages. You can call
`client.verifyDeployment` when the user selects a model or let the first
message trigger verification. Even after a session refresh, the client
can check an earlier reply against the evidence saved with its receipt.

| Stage | With `InferenceClient` | With standalone functions |
| --- | --- | --- |
| [Deployment](#deployment) | The client reuses a valid session for the model or verifies the deployment before sending. | Call `verifyDeployment` separately. Inference does not fetch attestations. |
| [Inference](#inference) | The client supplies the connection and any required model key. By default, it saves the receipt and evidence by response ID. | Supply the connection and an optional model key. Pass a fresh receipt for each reply you want to verify. |
| [Response](#response) | Pass the response ID to `client.verifyResponse` on the same client. | Pass the receipt and verified attestations to `verifyResponse`. |

Both entry points share the same inference path. The diagrams use
TypeScript names throughout.

```mermaid
flowchart LR
    Client("client.chat.completions.create"):::entry -->|verified session| Prepare("Prepare request"):::fn
    Standalone("createChatCompletion"):::entry -->|caller options| Prepare
    Prepare --> Send("Send request"):::fn
    Send --> Read("Read response"):::fn
    Read --> Receipt["Receipt"]:::data

    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
```

The SDK uses the endpoint, signing algorithm and encryption mode to decide
whether to pin a model key, whose signature to accept and where to read the
response ID. It prepares each retry separately. The receipt records the
exchange that produced the response.

## One Chat request

In this [standalone Chat example](./examples/example-js/chat-completions-standalone.ts),
the selected model key pins the request to a verified replica. Keep the
attestations to check who signed the response and the receipt to check
what they signed.

```mermaid
flowchart LR
    D("verifyDeployment"):::entry -->|model key| I("createChatCompletion"):::entry
    I -->|receipt| V("verifyResponse"):::entry
    D -->|verified attestations| V

    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

The [step-by-step example](./examples/example-js/chat-completions-standalone-detailed.ts)
follows the three stages below. Solid arrows show data flow. Dashed arrows
show the operations behind a public function.

### Deployment

The SDK verifies the Gateway first. For a model that supports attestation,
it then verifies model reports and selects a routing key. Golden Measurements
requires both Gateway and model evidence to match the signed catalog.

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
    E -->|Golden enabled| V("verifyGoldenMeasurements"):::fn
    V -->|catalog match| A["AttestationVerificationResult"]:::data
    E -->|select model key| A

    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
```

### Inference

To verify a standalone request later, pass a fresh receipt. The SDK fills
it with the response ID and the exact request and response bytes. Read
a stream to the end before verification, even if the ID arrives earlier.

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

Pass the receipt and the verified attestations to the standalone verifier.
It fetches the signature by ID unless you supply one, checks that the
endpoint allows that signer, and verifies the recorded bytes with the
attested key. Only one signature branch runs.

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

Pinning a model key asks the Gateway to route the request to a replica
with that key. Responses can pin a model key and still require a Gateway
signature.

These are the default rules for Ed25519 and ECDSA. A model signature
must match a verified model report.

| Endpoint | Supports a model key pin | Model E2EE | Accepted signer |
| --- | --- | --- | --- |
| Chat Completions | Yes | v4 or v3 | Gateway or model |
| Embeddings | Yes | v4 with the standard key | Gateway or model |
| Image generation | Yes | v4 with the standard key | Gateway or model |
| Responses | Yes | No | Gateway |
| Messages | No | No | Gateway |
| System One | Yes | No | Gateway or model |

### Classical and post-quantum E2EE

Both E2EE v4 paths pin the request to a verified model key. The SDK
decrypts the response for the caller. `verifyResponse` checks the signature
against the encrypted request and response bytes saved in the receipt.

```mermaid
flowchart TB
    D("verifyDeployment"):::entry -->|Classical| C["Ed25519 or ECDSA<br/>model key"]:::data
    D -->|Post-quantum| P["ML-DSA signing key<br/>X-Wing encryption key"]:::data

    C -->|ECDH| CE("Encrypt request<br/>Decrypt response"):::fn
    P -->|HPKE with X-Wing| PE("Encrypt request<br/>Decrypt response"):::fn

    CE -->|standard key| G["Signature from the<br/>Gateway or model"]:::data
    CE -->|ephemeral key| M["Signature from the<br/>selected replica"]:::data
    PE -->|ephemeral key| M
    G --> V("verifyResponse"):::entry
    M --> V

    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef data fill:#FFF3DC,stroke:#D9A354,color:#844B08,stroke-width:1.5px
```

With ephemeral keys, the SDK skips replicas whose reports fail verification.
At least one replica must pass, and the selected replica must sign the response.

**Classical E2EE** uses a standard model key by default. Only Chat with v4
can opt into ephemeral keys. If a replica rejects an ephemeral key, the
client can select another verified replica on retry. Standalone calls
keep the supplied key.

**Post-quantum E2EE** always uses v4. The same model report binds the
X-Wing encryption key and the ML-DSA-65 or ML-DSA-87 signing key. If the
replica rejects the key, the call ends without replaying the prompt.
The client selects a new key on the next call.

Plaintext ML-DSA requests skip model pinning and verify only the Gateway.
Using Golden Measurements with ML-DSA requires E2EE because the check
also needs a model report.

[Post-quantum endpoints and receipt IDs](./docs/post-quantum.md#verify-the-response) ·
[Post-quantum Chat examples](./examples/README.md#post-quantum-chat)

## Online and offline verification

`verifyDeployment` runs online. For [offline verification](./examples/README.md#offline-verification),
collect the attestation reports, client bindings and hardware collateral.
Verify the reports before fetching the Golden catalog. The SDK uses those
reports to include the matching Compose files in `GoldenMeasurementsCatalog`.

```mermaid
flowchart LR
    Deployment("verifyDeployment"):::entry -.-> Gateway("verifyGatewayAttestation"):::fn
    Deployment -.-> Model("verifyModelAttestation"):::fn
    Deployment -. optional .-> Golden("verifyGoldenMeasurements"):::fn
    Gateway -.-> GFetch("fetchGatewayAttestation<br/>fetchGatewayCollateral"):::fn
    Gateway -.-> GVerify["Local verification"]:::local
    Model -.-> MFetch("fetchModelAttestations<br/>fetchModelCollateral"):::fn
    Model -.-> MVerify["Local verification"]:::local
    Golden -.-> GoldenFetch("fetchGoldenMeasurementsCatalog"):::fn
    Golden -.-> GoldenVerify["Local verification"]:::local
    Response("verifyResponse"):::entry -.-> Signature("fetchCompletionSignature"):::fn
    Response -.-> RVerify["Local verification"]:::local

    classDef entry fill:#3657AA,stroke:#294898,color:#FFFFFF,stroke-width:1.5px
    classDef fn fill:#E7F4FF,stroke:#70A9DE,color:#155A9F,stroke-width:1.5px
    classDef local fill:#F3F1FC,stroke:#B8ABDE,color:#58408C,stroke-width:1.5px
```

For a local response check, pass the signature alongside the receipt and
verified attestations. Retrying a signature lookup never resends the prompt.

## State and caching

| Owner | What it keeps |
| --- | --- |
| Client | A verified session per model and, for each response ID, the receipt and evidence from that request. |
| Built-in hardware verifier | Reusable Intel, AMD or NVIDIA verification material. |
| Built-in Golden verifier | The signed catalog and its Compose files. Refreshing the catalog clears those files. |

[Sharing verifier instances](./examples/example-js/cache-reuse.ts) lets
independent clients and standalone calls reuse materials. Each client keeps
its own sessions and receipts. The receipt lifetime starts when the response
body finishes or fails. With Golden enabled, the client checks the
reports against the catalog on each attempt, even when it reuses a session.

## Follow a request in the source

[TypeScript](./js/docs/source-guide.md) · [Python](./py/docs/source-guide.md) ·
[Go](./go/docs/source-guide.md) · [Rust](./rs/docs/source-guide.md)
