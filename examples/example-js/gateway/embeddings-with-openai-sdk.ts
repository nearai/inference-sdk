import { InferenceClient } from '@nearai/inference-sdk';
import OpenAI from 'openai';
import { transportOptions } from '../utils/transport-options.ts';

const apiKey = process.env.NEARAI_API_KEY;
if (!apiKey) throw new Error('NEARAI_API_KEY is required');

const client = new InferenceClient({
  apiKey,
  baseUrl: process.env.NEARAI_BASE_URL,
  ...transportOptions(),
  e2ee: true,
});
const openai = new OpenAI({
  apiKey,
  baseURL: client.getBaseUrl(),
  fetch: client.fetch,
  maxRetries: 0,
});

const result = await openai.embeddings.create({
  model: process.env.NEARAI_MODEL ?? 'Qwen/Qwen3-Embedding-0.6B',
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
