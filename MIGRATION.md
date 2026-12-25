# Migrating from 0.5.0

## Update dependencies and imports

- In **JavaScript**, the root import selects the Node.js or browser entry.
  The Node.js client and `verifyDeployment` now pin the Gateway TLS key by default. Use
  `@nearai/inference-sdk/browser` to keep the previous Fetch behavior or
  `@nearai/inference-sdk/node` to select Node.js explicitly. Replace the
  `/ant` import with `/anthropic`.
- In **Python**, update OpenAI 2.x to `>=3.74.1,<4` and Anthropic 0.x to
  `>=2.23.0,<3`. When supplying the SDK transport to either provider, use
  `http_client=client.httpx2_client`. The [Anthropic example](examples/example-py/messages_with_anthropic_sdk.py)
  shows how to set the base URL and avoid a second layer of retries.
- The **Go** module requires Go 1.27.3 or later.
- In **Rust**, replace `chat_request`, `response_request` or `message_request`
  followed by `send` with `create_chat_completion`, `create_response` or
  `create_message`. Use the `_stream` variants for streaming. For raw HTTP,
  [build a request with `reqwest`](rs/docs/verification-guide.md#native-http)
  and pass it to `client.send`.

## Move inference to the Gateway

Direct inference and Image Provenance have been removed. Replace Direct
clients with an `InferenceClient` configured for the Gateway. Applications
that require image build provenance need a separate check for that guarantee.
[Golden Measurements](GOLDEN_MEASUREMENTS.md) checks attested deployments
against a signed catalog and requires both Gateway and model evidence.

Use the deployment check below to verify a model before sending a prompt.
For individual reports, use the standalone fetch functions in place of
`AttestationClient`. Move deployment callbacks into the corresponding
Gateway or model policy. The model callback receives the requested model ID.

| SDK | Previous call | Current call | Policy changes |
| --- | --- | --- | --- |
| [JavaScript](js/docs/api-reference.md#migration) | `client.verify(model)` | `client.verifyDeployment(model)` | Move `deploymentPolicy` to `modelVerification.policy.deployment`. |
| [Python](py/docs/api-reference.md#migration) | `await client.verify(model)` | `await client.verify_deployment(model)` | Move `deployment_policy` to `model_verification.policy.deployment`. |
| [Go](go/docs/api-reference.md#migration) | `client.Verify(ctx, model)` | `client.VerifyDeployment(ctx, model)` | Use `GatewayVerificationOptions` and `GatewayVerificationPolicy` for the Gateway. The old names refer to the model types. |
| [Rust](rs/docs/api-reference.md#migration) | `client.verify(model).await` | `client.verify_deployment(model).await` | Convert an existing client policy with `Some(policy.into())`. |

In Rust, handle `InferenceError::DeploymentVerification` when matching errors. Use
`partial_result()` for evidence already verified and `root_error()` for the
underlying error. Match `ApiError::HttpStatus { status, .. }` if you only need
the status, or read `retryable` for the retry decision. Deployment policy
failures now return `VerificationError::DeploymentRejected`.

## Model keys

Use the model key returned by deployment verification. It now carries the
key mode and, for [encrypted ML-DSA requests](docs/post-quantum.md), a
separate X-Wing encryption key. If you construct classical keys yourself,
use named fields in Go. In Rust, set `key_mode` and `xwing` to `None`
for a key with no declared mode.

## Check the upgrade

Run the [Chat example](examples/README.md) with a model you use. Verify the
response by ID after reading the entire body or stream. If you use a custom
policy, also check that rejecting a deployment prevents the inference request.
