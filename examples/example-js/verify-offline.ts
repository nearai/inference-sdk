import {
  createChatCompletion,
  createResponseReceipt,
  fetchCompletionSignature,
  fetchGatewayAttestation,
  fetchGatewayCollateral,
  fetchGoldenMeasurementsMaterials,
  fetchModelAttestations,
  fetchModelCollateral,
  GoldenMeasurementsCatalog,
  type GoldenMeasurementsMaterials,
  type VerifiedGatewayAttestation,
  type VerifiedModelAttestation,
  verifyGatewayAttestation,
  verifyGoldenMeasurements,
  verifyModelAttestation,
  verifyResponse,
} from '@nearai/inference-sdk';

const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  const chat = process.argv.includes('--chat');
  const apiKey = chat ? process.env.NEARAI_API_KEY : undefined;
  if (chat && !apiKey) throw new Error('NEARAI_API_KEY is required for Chat');

  const materials = await fetchAttestationMaterials();
  const { gateway, models } = await verifyAttestationsOffline(materials);

  // The verified reports determine which Compose files to download.
  const files = await fetchGoldenMeasurementsMaterials({ gateway, models });
  const result = await verifyGoldenMeasurementsOffline(gateway, models, files);
  console.log(result);
  if (!apiKey) return;

  const { receipt, signature } = await fetchResponseMaterials(apiKey, gateway);
  const verified = await verifyResponse(receipt, {
    signature,
    gateway,
    models,
  });
  console.log(`Verified ${verified.signatureKind} response offline.`);
}

async function fetchAttestationMaterials() {
  const report = await fetchGatewayAttestation({ baseUrl: BASE_URL });
  const { attestations, clientBinding } = await fetchModelAttestations({
    model: MODEL,
    baseUrl: BASE_URL,
  });
  if (!attestations.length) throw new Error('No model attestation returned');

  const gatewayInput = {
    ...report,
    collateral: await fetchGatewayCollateral(report),
  };
  const modelInputs = [];
  for (const attestation of attestations) {
    const item = { attestation, clientBinding };
    modelInputs.push({ ...item, collateral: await fetchModelCollateral(item) });
  }
  return { gatewayInput, modelInputs };
}

async function verifyAttestationsOffline(
  materials: Awaited<ReturnType<typeof fetchAttestationMaterials>>,
) {
  const gateway = await verifyGatewayAttestation(materials.gatewayInput);
  const models = await Promise.all(
    materials.modelInputs.map(verifyModelAttestation),
  );
  return { gateway, models };
}

async function verifyGoldenMeasurementsOffline(
  gateway: VerifiedGatewayAttestation,
  models: VerifiedModelAttestation[],
  files: GoldenMeasurementsMaterials,
) {
  const catalog = await GoldenMeasurementsCatalog.fromSigned(
    files.catalogJson,
    files.signatureBundle,
    files.composeFiles,
  );
  return verifyGoldenMeasurements({ gateway, models, catalog });
}

async function fetchResponseMaterials(
  apiKey: string,
  gateway: VerifiedGatewayAttestation,
) {
  const connection = { apiKey, baseUrl: BASE_URL };
  const receipt = createResponseReceipt();
  await createChatCompletion(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_completion_tokens: 1024,
    },
    { ...connection, receipt },
  );
  const signature = await fetchCompletionSignature({
    ...connection,
    completionId: receipt.id,
    signingAlgo: gateway.signer.signingAlgo,
  });
  return { receipt, signature };
}

await main();
