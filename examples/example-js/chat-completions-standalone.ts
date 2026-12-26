import {
  type ChatCompletionOptions,
  createChatCompletion,
  createPinnedTlsFetch,
  createResponseReceipt,
  type VerifyResponseOptions,
  verifyDeployment,
  verifyResponse,
} from '@nearai/inference-sdk';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  // 1. Verify the deployment

  const deployment = await verifyDeployment(MODEL, {
    baseUrl: BASE_URL,
    goldenMeasurements: true,
  });
  const { gateway, models, modelKey, goldenMeasurements } = deployment;
  if (!goldenMeasurements)
    throw new Error('Missing Golden Measurements result');
  console.log(
    `Verified the Gateway and ${goldenMeasurements.models.length} model reports against Golden catalog ${goldenMeasurements.digest}.`,
  );

  if (gateway.tlsBinding.kind !== 'attested' || !modelKey)
    throw new Error('Missing verified Gateway TLS pin or model key');

  // Pin both inference and signature lookups to the verified Gateway.
  const connection = {
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    fetch: createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint),
  };

  const options = { ...connection, modelKey, e2ee: true };
  const verification = { ...connection, gateway, models };

  // Reuse the deployment for both requests. Each gets its own receipt.
  await runNonStreamingExample(options, verification);
  await runStreamingExample(options, verification);
}

async function runNonStreamingExample(
  options: ChatCompletionOptions,
  verification: VerifyResponseOptions,
): Promise<void> {
  // 2. Send an encrypted Chat request

  const receipt = createResponseReceipt();
  const completion = await createChatCompletion(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_completion_tokens: 1024,
    },
    { ...options, receipt },
  );

  // 3. Verify the response signature

  const verified = await verifyResponse(receipt, verification);
  console.log(`Verified ${verified.signatureKind} response.`);
  console.log(completion.choices[0]?.message.content ?? '');
}

async function runStreamingExample(
  options: ChatCompletionOptions,
  verification: VerifyResponseOptions,
): Promise<void> {
  // 2. Send an encrypted Chat request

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

  // 3. Verify the response signature

  const verified = await verifyResponse(receipt, verification);
  console.log(`Verified ${verified.signatureKind} streaming response.`);
}

await main();
