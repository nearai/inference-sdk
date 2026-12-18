import {
  createDefaultGoldenMeasurementsVerifier,
  InferenceClient,
} from '@nearai/inference-sdk/node';

const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL = process.env.NEARAI_MODEL ?? 'z-ai/glm-5.3-flash';

async function main(): Promise<void> {
  const client = new InferenceClient({
    baseUrl: BASE_URL,
    goldenMeasurements: createDefaultGoldenMeasurementsVerifier(),
  });
  const result = await client.verify(MODEL);
  console.log(result.goldenMeasurements);
}

await main();
