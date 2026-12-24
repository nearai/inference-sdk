import {
  fetchModelAttestations,
  fetchModelCollateral,
  verifyModelAttestation,
} from '@nearai/inference-sdk';

const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL = process.env.NEARAI_MODEL;

async function main(): Promise<void> {
  const models = MODEL
    ? [MODEL]
    : ['z-ai/glm-5.3-flash', 'deepseek-ai/DeepSeek-V4.1-Flash-1214'];

  for (const model of models) {
    try {
      await verifyModel(model);
    } catch (error) {
      console.error('Attestation rejected for', model, error);
      process.exitCode = 1;
    }
  }
}

async function verifyModel(model: string) {
  const { attestations, clientBinding } = await fetchModelAttestations({
    baseUrl: BASE_URL,
    model,
  });
  if (!attestations.length) throw new Error('No model attestation returned');
  for (const attestation of attestations) {
    const report = { attestation, clientBinding };
    const collateral = await fetchModelCollateral(report);
    const verified = await verifyModelAttestation({ ...report, collateral });
    console.log({
      model,
      cpu: collateral.cpu.kind,
      ...verified.deployment.runtimeMeasurements,
      tcb: verified.tcbStatus,
      gpu: verified.gpuEvidence,
      composeManagerVerified: verified.deployment.composeManager !== undefined,
    });
  }
}

await main();
