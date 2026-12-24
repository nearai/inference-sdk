import { InferenceClient } from '@nearai/inference-sdk';
import { transportOptions } from '../utils/transport-options.ts';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL = process.env.NEARAI_MODEL ?? 'z-ai/glm-5.3-flash';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');
  const signal = AbortSignal.timeout(120_000);
  const inferenceClient = new InferenceClient({
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    ...transportOptions(),
  });
  await runNonStreamingExample(inferenceClient, signal);
  await runStreamingExample(inferenceClient, signal);
}

async function runNonStreamingExample(
  inferenceClient: InferenceClient,
  signal: AbortSignal,
): Promise<void> {
  const response = await inferenceClient.responses.create(
    {
      model: MODEL,
      input: 'Reply with the word ok.',
      max_output_tokens: 1024,
      store: false,
    },
    { signal },
  );
  const verified = await inferenceClient.verifyResponse(response.id);
  console.log(`Verified ${verified.signatureKind} response.`);
  console.log(response.output_text);
}

async function runStreamingExample(
  inferenceClient: InferenceClient,
  signal: AbortSignal,
): Promise<void> {
  const stream = await inferenceClient.responses.create(
    {
      model: MODEL,
      input: 'Reply with the word ok.',
      max_output_tokens: 1024,
      store: false,
      stream: true,
    },
    { signal },
  );
  let id: string | undefined;
  // Stream text as it arrives; verify the receipt after full consumption.
  for await (const event of stream) {
    if (event.type === 'response.created') id = event.response.id;
    if (event.type === 'response.output_text.delta')
      process.stdout.write(event.delta);
  }
  process.stdout.write('\n');
  if (!id) throw new Error('Stream returned no response ID');
  const verified = await inferenceClient.verifyResponse(id);
  console.log(`Verified ${verified.signatureKind} streaming response.`);
}

await main();
