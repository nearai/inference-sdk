import {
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
  // Both clients and standalone calls share the same verifier caches.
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

  await clientA.verifyDeployment(MODEL);
  await clientB.verifyDeployment(MODEL);

  await verifyDeployment(MODEL, options);
  await verifyDeployment(MODEL, options);
}

await main();
