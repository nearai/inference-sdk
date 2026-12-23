import {
  fetchModelAttestations,
  fetchModelCollateral,
  verifyModelAttestation,
} from '@nearai/inference-sdk';

const models = process.env.NEARAI_MODEL
  ? [process.env.NEARAI_MODEL]
  : ['z-ai/glm-5.3-flash', 'deepseek-ai/DeepSeek-V4.1-Flash-1214'];

async function verifyModel(model: string) {
  const { attestations, clientBinding } = await fetchModelAttestations({
    baseUrl: process.env.NEARAI_BASE_URL,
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

for (const model of models) {
  try {
    await verifyModel(model);
  } catch (error) {
    console.error('Attestation rejected for', model, error);
    process.exitCode = 1;
  }
}
