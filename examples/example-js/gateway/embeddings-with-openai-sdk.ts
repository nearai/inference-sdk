import {
  type CreateEmbeddingResponse,
  InferenceClient,
} from '@nearai/inference-sdk/node';
import OpenAI from 'openai';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL = process.env.NEARAI_MODEL ?? 'Qwen/Qwen3-Embedding-0.6B';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const inferenceClient = new InferenceClient({
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    signingAlgo: 'ml-dsa-65',
    e2ee: true,
  });
  const openai = new OpenAI({
    apiKey: API_KEY,
    baseURL: inferenceClient.getBaseUrl(),
    fetch: inferenceClient.fetch,
    maxRetries: 0,
  });

  const result: CreateEmbeddingResponse = await openai.embeddings.create({
    model: MODEL,
    input: ['hello', 'world'],
    encoding_format: 'float',
  });
  if (result.id) {
    const receipt = await inferenceClient.verifyResponse(result.id);
    console.log(`Verified ${receipt.signatureKind} response.`);
  }
  for (const { index, embedding } of result.data) {
    console.log(`Embedding ${index}: ${embedding.length} dimensions`);
  }
}

await main();
