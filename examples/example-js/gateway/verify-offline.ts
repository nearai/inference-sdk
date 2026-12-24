import { readFile, writeFile } from 'node:fs/promises';
import { deserialize, serialize } from 'node:v8';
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

async function main(): Promise<void> {
  const [action, path, ...extra] = process.argv.slice(2);
  if (!extra.length && path && action === 'prepare') {
    // V8 serialization preserves binary collateral and the signed catalog bytes.
    await writeFile(path, serialize(await prepare()), {
      flag: 'wx',
      mode: 0o600,
    });
  } else if (!extra.length && path && action === 'verify') {
    // Only load trusted files. They supply the nonces and NVIDIA public keys.
    console.log(await verify(deserialize(await readFile(path))));
  } else {
    throw new Error(
      'Usage: node gateway/verify-offline.ts <prepare|verify> <file>',
    );
  }
}

async function prepare() {
  const baseUrl = process.env.NEARAI_BASE_URL;
  const model =
    process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';
  const report = await fetchGatewayAttestation({ baseUrl });
  const gatewayInput = {
    ...report,
    collateral: await fetchGatewayCollateral(report),
  };
  const gateway = await verifyGatewayAttestation(gatewayInput);
  if (gateway.tlsBinding.kind !== 'attested')
    throw new Error('Missing Gateway TLS binding');

  const { attestations, clientBinding } = await fetchModelAttestations({
    model,
    baseUrl,
    fetch: createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint),
  });
  if (!attestations.length) throw new Error('No model attestation returned');
  const modelInputs = [];
  for (const attestation of attestations) {
    const item = { attestation, clientBinding };
    modelInputs.push({ ...item, collateral: await fetchModelCollateral(item) });
  }
  const models = await Promise.all(modelInputs.map(verifyModelAttestation));
  const files = await fetchGoldenMeasurementsMaterials({ gateway, models });
  return { gatewayInput, modelInputs, files };
}

async function verify({
  gatewayInput,
  modelInputs,
  files,
}: Awaited<ReturnType<typeof prepare>>) {
  if (!modelInputs.length) throw new Error('Missing model attestation');
  // Omitting collateral would let the SDK fetch it online.
  if ([gatewayInput, ...modelInputs].some((input) => !input.collateral))
    throw new Error('Missing offline collateral');

  const gateway = await verifyGatewayAttestation(gatewayInput);
  if (gateway.tlsBinding.kind !== 'attested')
    throw new Error('Missing Gateway TLS binding');
  const models = await Promise.all(modelInputs.map(verifyModelAttestation));
  const catalog = await GoldenMeasurementsCatalog.fromSigned(
    files.catalogJson,
    files.signatureBundle,
    files.composeFiles,
  );
  return verifyGoldenMeasurements({ gateway, models, catalog });
}

await main();
