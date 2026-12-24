import {
  createPinnedTlsFetch,
  fetchGatewayAttestation,
  fetchGatewayCollateral,
  fetchGoldenMeasurementsMaterials,
  fetchModelAttestations,
  fetchModelCollateral,
  GoldenMeasurementsCatalog,
  verifyGatewayAttestation,
  verifyGoldenMeasurements,
  verifyModelAttestation,
} from '@nearai/inference-sdk';

const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  // Only prepare() needs network access.
  const materials = await prepare();
  const result = await verify(materials);
  console.log(result);
}

async function prepare() {
  const report = await fetchGatewayAttestation({ baseUrl: BASE_URL });
  const gatewayInput = {
    ...report,
    collateral: await fetchGatewayCollateral(report),
  };
  const gateway = await verifyGatewayAttestation(gatewayInput);
  if (gateway.tlsBinding.kind !== 'attested')
    throw new Error('Missing Gateway TLS binding');

  const { attestations, clientBinding } = await fetchModelAttestations({
    model: MODEL,
    baseUrl: BASE_URL,
    fetch: createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint),
  });
  if (!attestations.length) throw new Error('No model attestation returned');
  const modelInputs = [];
  for (const attestation of attestations) {
    const item = { attestation, clientBinding };
    modelInputs.push({ ...item, collateral: await fetchModelCollateral(item) });
  }
  const models = await Promise.all(modelInputs.map(verifyModelAttestation));
  const golden = await fetchGoldenMeasurementsMaterials({ gateway, models });
  return { gatewayInput, modelInputs, golden };
}

async function verify(materials: Awaited<ReturnType<typeof prepare>>) {
  const { gatewayInput, modelInputs, golden } = materials;
  const gateway = await verifyGatewayAttestation(gatewayInput);
  if (gateway.tlsBinding.kind !== 'attested')
    throw new Error('Missing Gateway TLS binding');
  const models = await Promise.all(modelInputs.map(verifyModelAttestation));
  const catalog = await GoldenMeasurementsCatalog.fromSigned(
    golden.catalogJson,
    golden.signatureBundle,
    golden.composeFiles,
  );
  return verifyGoldenMeasurements({ gateway, models, catalog });
}

await main();
