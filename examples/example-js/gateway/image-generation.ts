import { InferenceClient } from '@nearai/inference-sdk/node';
import { transportOptions } from '../utils/transport-options.ts';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL = process.env.NEARAI_MODEL ?? 'black-forest-labs/FLUX.2-klein-4B';

if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

const client = new InferenceClient({
  apiKey: API_KEY,
  baseUrl: BASE_URL,
  ...transportOptions(),
  e2ee: true,
});

const result = await client.images.generate({
  model: MODEL,
  prompt: 'A small sailboat on a calm lake',
});
if (result.id) {
  const verified = await client.verifyResponse(result.id);
  console.log(`Verified ${verified.signatureKind} response.`);
}
console.log(`Generated images: ${result.data?.length}`);
