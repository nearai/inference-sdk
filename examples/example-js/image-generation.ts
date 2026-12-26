import { InferenceClient } from '@nearai/inference-sdk';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL = process.env.NEARAI_MODEL ?? 'black-forest-labs/FLUX.2-klein-4B';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const client = new InferenceClient({
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    e2ee: true,
  });

  const result = await client.images.generate({
    model: MODEL,
    prompt: 'A small sailboat on a calm lake',
  });
  await client.verifyResponse(result.id);
  console.log(`Generated images: ${result.data?.length}`);
}

await main();
