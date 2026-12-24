import { InferenceClient } from '@nearai/inference-sdk';
import { transportOptions } from '../utils/transport-options.ts';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL = process.env.NEARAI_MODEL ?? 'Qwen/Qwen3-Embedding-0.6B';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const client = new InferenceClient({
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    ...transportOptions(),
    e2ee: true,
  });

  const result = await client.embeddings.create({
    model: MODEL,
    input: ['hello', 'world'],
    encoding_format: 'float',
  });
  // A missing ID is allowed. Reject malformed IDs instead of skipping verification.
  if ('id' in result) {
    if (typeof result.id !== 'string' || !result.id)
      throw new Error('Invalid embedding receipt ID');
    await client.verifyResponse(result.id);
  }
  for (const { index, embedding } of result.data) {
    console.log(`Embedding ${index} has ${embedding.length} dimensions.`);
  }
}

await main();
