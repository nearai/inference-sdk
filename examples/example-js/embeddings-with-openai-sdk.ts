import {
  type CreateEmbeddingResponse,
  InferenceClient,
} from '@nearai/inference-sdk';
import OpenAI from 'openai';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL = process.env.NEARAI_MODEL ?? 'Qwen/Qwen3-Embedding-0.6B';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const client = new InferenceClient({
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    signingAlgo: 'ml-dsa-65',
    e2ee: true,
  });
  const openai = new OpenAI({
    apiKey: API_KEY,
    baseURL: client.getBaseUrl(),
    fetch: client.fetch,
    maxRetries: 0,
  });

  const result = (await openai.embeddings.create({
    model: MODEL,
    input: ['hello', 'world'],
    encoding_format: 'float',
  })) as CreateEmbeddingResponse;
  await client.verifyResponse(result.id);
  for (const { index, embedding } of result.data) {
    console.log(`Embedding ${index} has ${embedding.length} dimensions.`);
  }
}

await main();
