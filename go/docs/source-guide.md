# Following a Go request

Start with the [SDK flow diagrams](../../ARCHITECTURE.md).
[Client methods](../client_inference.go) and [package functions](../inference_api.go)
use the same [OpenAI and Anthropic services](../providers.go).
[System One](../inference_systemone.go) builds its own HTTP request and
joins the same execution path.

## How a request gets its destination

- The [client target](../client_target.go) obtains a verified session for
  the model. The session provides an HTTP transport, a routing key when
  needed and the evidence for checking the response.
- A [standalone call](../inference_standalone.go) takes its transport,
  optional model key and optional receipt from the caller.

The [inference plan](../inference_plan.go) determines whether to pin a key,
which signatures to accept and where to read the response ID. A Responses
request can pin a model key and still require a Gateway signature.

## What survives a retry

OpenAI and Anthropic own retries for their methods. The
[HTTP transport](../transport_retry.go) owns retries for System One and
raw requests. [Execution](../inference_execute.go) selects a target and
[prepares a fresh request](../inference_request.go) on each attempt.
For classical E2EE, the client can replace a rejected ephemeral key on retry.
A standalone call keeps its supplied key. A rejected ML-DSA key ends the call.

[Receipt capture](../response_capture.go) reserves a streaming ID when it
first appears. [Verification](../response_verify.go) waits for the body to
finish and uses the evidence from the attempt that produced it.

## Where state lives

| Owner | Lifetime |
| --- | --- |
| [Deployments](../client_deployments.go) | Concurrent calls share a session per model until expiry or replacement. |
| [Receipts](../client_receipts.go) | The retention period starts when the response body finishes or fails. |
| [Hardware verifiers](../attestation_verifiers.go) | Sharing a verifier shares its collateral cache. |
| [Golden verifier](../golden_source.go) | The catalog and its Compose files refresh together. Each check matches the current evidence. |
