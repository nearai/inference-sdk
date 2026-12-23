import {
  type AttestationVerificationResult,
  createDefaultAmdCpuVerifier,
  createDefaultGoldenMeasurementsVerifier,
  createDefaultIntelCpuVerifier,
  createDefaultNvidiaGpuVerifier,
  InferenceClient,
  verifyDeployment,
} from '@nearai/inference-sdk';

const model =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

// Reuse the verifier instances to share their caches.
const cpu = {
  intel: createDefaultIntelCpuVerifier(),
  amd: createDefaultAmdCpuVerifier(),
};
const gpu = { nvidia: createDefaultNvidiaGpuVerifier() };
const goldenMeasurements = createDefaultGoldenMeasurementsVerifier();

const options = {
  baseUrl: process.env.NEARAI_BASE_URL,
  gatewayVerification: { verifiers: { cpu } },
  modelVerification: { verifiers: { cpu, gpu } },
  goldenMeasurements,
};

const clientA = new InferenceClient(options);
const clientB = new InferenceClient(options);

function show(label: string, result: AttestationVerificationResult) {
  if (!result.goldenMeasurements)
    throw new Error('Missing Golden Measurements result');
  const nonce = result.gateway.report.nonce.slice(0, 12);
  const digest = result.goldenMeasurements.digest.slice(0, 12);
  console.log(
    `${label.padEnd(16)} Gateway nonce ${nonce}  Catalog digest ${digest}`,
  );
}

// Only the second call on A reuses a session. All five calls check Golden.
show('Client A', await clientA.verifyDeployment(model));
show('Client A again', await clientA.verifyDeployment(model));
show('Client B', await clientB.verifyDeployment(model));
show('Standalone 1', await verifyDeployment(model, options));
show('Standalone 2', await verifyDeployment(model, options));
