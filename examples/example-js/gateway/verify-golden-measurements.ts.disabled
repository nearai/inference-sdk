import {
  createDefaultGoldenMeasurementsVerifier,
  InferenceClient,
} from '@nearai/inference-sdk/node';

const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  const chat = process.argv.includes('--chat');
  const apiKey = chat ? process.env.NEARAI_API_KEY : undefined;
  if (chat && !apiKey) throw new Error('NEARAI_API_KEY is required for Chat');

  const client = new InferenceClient({
    apiKey,
    baseUrl: BASE_URL,
    goldenMeasurements: createDefaultGoldenMeasurementsVerifier(),
  });
  const result = await client.verify(MODEL);
  if (!result.models.length) console.log('Gateway only');
  console.log(result.goldenMeasurements);
  if (!chat) return;

  const completion = await client.chat.completions.create({
    model: MODEL,
    messages: [{ role: 'user', content: 'Reply with the word ok.' }],
    max_completion_tokens: 1024,
  });
  await client.verifyResponse(completion.id);
  console.log(completion.choices[0]?.message.content ?? '');
}

await main();
