import {
  createChatCompletion,
  createPinnedTlsFetch,
  createResponseReceipt,
  fetchCompletionSignature,
  fetchGatewayAttestation,
  fetchGatewayCollateral,
  fetchGoldenMeasurementsCatalog,
  fetchModelAttestations,
  fetchModelCollateral,
  type ModelKey,
  type VerifiedModelAttestation,
  verifyGatewayAttestation,
  verifyGoldenMeasurements,
  verifyModelAttestation,
  verifyResponse,
} from '@nearai/inference-sdk';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const signingAlgo = 'ed25519';

  // 1. Verify the deployment

  // 1.1 Verify the Gateway and pin its TLS key.
  const fetchedGateway = await fetchGatewayAttestation({
    baseUrl: BASE_URL,
    signingAlgo,
  });
  const gatewayCollateral = await fetchGatewayCollateral(fetchedGateway);

  // Check the report locally against the nonce we sent and the TLS key we saw.
  const gateway = await verifyGatewayAttestation({
    attestation: fetchedGateway.attestation,
    clientBinding: fetchedGateway.clientBinding,
    collateral: gatewayCollateral,
  });

  if (gateway.signer.signingAlgo !== signingAlgo)
    throw new Error('Unexpected Gateway signing algorithm');
  if (gateway.tlsBinding.kind !== 'attested')
    throw new Error('Missing verified Gateway TLS pin');

  // Use the attested TLS key for every subsequent Gateway request.
  const gatewayConnection = {
    baseUrl: BASE_URL,
    fetch: createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint),
  };

  // 1.2 Verify each model replica.
  const fetchedModels = await fetchModelAttestations({
    ...gatewayConnection,
    model: MODEL,
    signingAlgo,
  });

  // The reports share a nonce. Fetch collateral for each replica's hardware.
  const models: VerifiedModelAttestation[] = [];
  for (const attestation of fetchedModels.attestations) {
    const collateral = await fetchModelCollateral({
      attestation,
      clientBinding: fetchedModels.clientBinding,
    });

    // Supplying collateral keeps this check local, including any GPU evidence.
    const model = await verifyModelAttestation({
      attestation,
      clientBinding: fetchedModels.clientBinding,
      collateral,
    });
    models.push(model);
  }

  // 1.3 Check the Gateway and model reports against Golden Measurements.
  const catalog = await fetchGoldenMeasurementsCatalog({ gateway, models });

  // The catalog includes the Compose files needed for this local check.
  const goldenMeasurements = await verifyGoldenMeasurements({
    gateway,
    models,
    catalog,
  });

  console.log(
    `Verified the Gateway and ${models.length} model reports against Golden catalog ${goldenMeasurements.digest}.`,
  );

  // 1.4 Select a verified model key for routing and encryption.
  const publicKey = models.find(
    (model) =>
      model.signer.signingAlgo === signingAlgo && model.signingPublicKey,
  )?.signingPublicKey;
  if (!publicKey) throw new Error('No verified Ed25519 model key');

  // Pin the request to one verified replica. The SDK derives the encryption
  // key from that replica's Ed25519 signing key.
  const modelKey: ModelKey = { signingAlgo, publicKey, keyMode: 'standard' };

  // 2. Send an encrypted Chat request

  // 2.1 Use the pinned connection and a fresh receipt for this request.
  const connection = { ...gatewayConnection, apiKey: API_KEY };
  const receipt = createResponseReceipt();

  // 2.2 Encrypt the prompt for the selected replica. The receipt records
  // the response ID and the exact encrypted request and response bytes.
  const completion = await createChatCompletion(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_completion_tokens: 1024,
    },
    { ...connection, modelKey, e2ee: true, receipt },
  );

  // 3. Verify the response signature

  // 3.1 Fetch the signature by the response ID stored in the receipt.
  const signature = await fetchCompletionSignature({
    ...connection,
    completionId: receipt.id,
    signingAlgo,
  });

  // 3.2 Verify the recorded bytes locally with the signer's attested key.
  const verified = await verifyResponse(receipt, {
    signature,
    gateway,
    models,
  });

  console.log(`Verified ${verified.signatureKind} response.`);
  console.log(completion.choices[0]?.message.content ?? '');
}

await main();
