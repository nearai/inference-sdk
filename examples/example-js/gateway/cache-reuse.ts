import {
  type AttestationVerificationResult,
  createDefaultAmdCpuVerifier,
  createDefaultGoldenMeasurementsVerifier,
  createDefaultIntelCpuVerifier,
  createDefaultNvidiaGpuVerifier,
  InferenceClient,
  verifyDeployment,
} from '@nearai/inference-sdk';

const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  // Reuse the verifier instances to share their caches.
  const cpu = {
    intel: createDefaultIntelCpuVerifier(),
    amd: createDefaultAmdCpuVerifier(),
  };
  const gpu = { nvidia: createDefaultNvidiaGpuVerifier() };
  const goldenMeasurements = createDefaultGoldenMeasurementsVerifier();

  const options = {
    baseUrl: BASE_URL,
    gatewayVerification: { verifiers: { cpu } },
    modelVerification: { verifiers: { cpu, gpu } },
    goldenMeasurements,
  };

  const clientA = new InferenceClient(options);
  const clientB = new InferenceClient(options);

  // Only the second call on A reuses a session. All five calls check Golden.
  show('Client A', await clientA.verifyDeployment(MODEL));
  show('Client A again', await clientA.verifyDeployment(MODEL));
  show('Client B', await clientB.verifyDeployment(MODEL));
  show('Standalone 1', await verifyDeployment(MODEL, options));
  show('Standalone 2', await verifyDeployment(MODEL, options));
}

function show(label: string, result: AttestationVerificationResult) {
  if (!result.goldenMeasurements)
    throw new Error('Missing Golden Measurements result');
  const nonce = result.gateway.report.nonce.slice(0, 12);
  const digest = result.goldenMeasurements.digest.slice(0, 12);
  console.log(
    `${label.padEnd(16)} Gateway nonce ${nonce}  Catalog digest ${digest}`,
  );
}

await main();
