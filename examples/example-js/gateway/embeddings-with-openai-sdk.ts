import { InferenceClient } from '@nearai/inference-sdk/node';
import OpenAI from 'openai';
import { transportOptions } from '../utils/transport-options.ts';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL = process.env.NEARAI_MODEL ?? 'Qwen/Qwen3-Embedding-0.6B';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const inferenceClient = new InferenceClient({
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    ...transportOptions(),
    e2ee: true,
  });
  const openai = new OpenAI({
    apiKey: API_KEY,
    baseURL: inferenceClient.getBaseUrl(),
    fetch: inferenceClient.fetch,
    maxRetries: 0,
  });

  const result = await openai.embeddings.create({
    model: MODEL,
    input: ['hello', 'world'],
    encoding_format: 'float',
  });
  for (const { index, embedding } of result.data) {
    console.log(`Embedding ${index}: ${embedding.length} dimensions`);
  }
}

await main();
