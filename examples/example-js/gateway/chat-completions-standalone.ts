import {
  type ChatCompletionOptions,
  createChatCompletion,
  createOhttpFetch,
  createPinnedTlsFetch,
  createResponseReceipt,
  type VerifyResponseOptions,
  verifyDeployment,
  verifyResponse,
} from '@nearai/inference-sdk';
import { transportOptions } from '../utils/transport-options.ts';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const deployment = await verifyDeployment(MODEL, {
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    ...transportOptions(),
    e2ee: true,
    goldenMeasurements: true,
  });
  const {
    gateway,
    models,
    modelKey,
    ohttpKeyConfig,
    goldenMeasurements: golden,
  } = deployment;
  if (!golden) throw new Error('Missing Golden Measurements result');
  console.log(
    `Verified the Gateway and ${golden.models.length} model reports against Golden catalog ${golden.digest}.`,
  );

  if (gateway.tlsBinding.kind !== 'attested')
    throw new Error('Expected TLS-bound Gateway evidence');
  const pinned = createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint);
  const connection = { apiKey: API_KEY, baseUrl: BASE_URL, fetch: pinned };
  const options = {
    ...connection,
    fetch: ohttpKeyConfig
      ? createOhttpFetch({
          keyConfig: ohttpKeyConfig,
          baseUrl: BASE_URL,
          fetch: pinned,
        })
      : pinned,
    modelKey,
    e2ee: true,
  };
  const verification = { ...connection, gateway, models };

  await runNonStreamingExample(options, verification);
  await runStreamingExample(options, verification);
}

async function runNonStreamingExample(
  options: ChatCompletionOptions,
  verification: VerifyResponseOptions,
): Promise<void> {
  const receipt = createResponseReceipt();
  const completion = await createChatCompletion(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_completion_tokens: 1024,
    },
    { ...options, receipt },
  );

  const verified = await verifyResponse(receipt, verification);
  console.log(`Verified ${verified.signatureKind} response.`);
  console.log(completion.choices[0]?.message.content ?? '');
}

async function runStreamingExample(
  options: ChatCompletionOptions,
  verification: VerifyResponseOptions,
): Promise<void> {
  const receipt = createResponseReceipt();
  const stream = await createChatCompletion(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_completion_tokens: 1024,
      stream: true,
    },
    { ...options, receipt },
  );
  // Streamed text is provisional until the stream ends and the receipt verifies.
  for await (const chunk of stream) {
    process.stdout.write(chunk.choices[0]?.delta.content ?? '');
  }
  process.stdout.write('\n');

  const verified = await verifyResponse(receipt, verification);
  console.log(`Verified ${verified.signatureKind} streaming response.`);
}

await main();
