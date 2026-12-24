import Anthropic from '@anthropic-ai/sdk';
import { InferenceClient } from '@nearai/inference-sdk';
import { transportOptions } from '../utils/transport-options.ts';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL = process.env.NEARAI_MODEL ?? 'anthropic/claude-haiku-4-5';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');
  const signal = AbortSignal.timeout(120_000);
  const inferenceClient = new InferenceClient({
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    ...transportOptions(),
  });
  const api = new Anthropic({
    apiKey: API_KEY,
    baseURL: inferenceClient.getBaseUrl().replace(/v1\/$/, ''),
    fetch: inferenceClient.fetch,
    maxRetries: 0,
  });
  await runNonStreamingExample(api, inferenceClient, signal);
  await runStreamingExample(api, inferenceClient, signal);
}

async function runNonStreamingExample(
  api: Anthropic,
  inferenceClient: InferenceClient,
  signal: AbortSignal,
): Promise<void> {
  const response = await api.messages.create(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_tokens: 128,
    },
    { signal },
  );
  const verified = await inferenceClient.verifyResponse(response.id);
  console.log(`Verified ${verified.signatureKind} response.`);
  console.log(
    response.content
      .filter((block) => block.type === 'text')
      .map((block) => block.text)
      .join(''),
  );
}

async function runStreamingExample(
  api: Anthropic,
  inferenceClient: InferenceClient,
  signal: AbortSignal,
): Promise<void> {
  const stream = await api.messages.create(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_tokens: 128,
      stream: true,
    },
    { signal },
  );
  let id: string | undefined;
  // Stream text as it arrives; verify the receipt after full consumption.
  for await (const event of stream) {
    if (event.type === 'message_start') id = event.message.id;
    if (
      event.type === 'content_block_delta' &&
      event.delta.type === 'text_delta'
    )
      process.stdout.write(event.delta.text);
  }
  process.stdout.write('\n');
  if (!id) throw new Error('Stream returned no response ID');
  const verified = await inferenceClient.verifyResponse(id);
  console.log(`Verified ${verified.signatureKind} streaming response.`);
}

await main();
