import {
  createChatCompletion,
  createResponseReceipt,
  verifyDeployment,
  verifyResponse,
} from '@nearai/inference-sdk';
import { transportOptions } from '../utils/transport-options.ts';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const options = {
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    ...transportOptions(),
    e2ee: true,
    goldenMeasurements: true,
  };

  const deployment = await verifyDeployment(MODEL, options);
  const golden = deployment.goldenMeasurements;
  if (!golden) throw new Error('Missing Golden Measurements result');
  console.log(
    `Verified the Gateway and ${golden.models.length} model reports against Golden catalog ${golden.digest}.`,
  );

  const request = {
    model: MODEL,
    messages: [{ role: 'user' as const, content: 'Reply with the word ok.' }],
    max_completion_tokens: 1024,
  };

  // Each standalone Chat request verifies the deployment again.
  const receipt = createResponseReceipt();
  const completion = await createChatCompletion(request, {
    ...options,
    receipt,
  });
  const verified = await verifyResponse(receipt);
  console.log(`Verified ${verified.signatureKind} response.`);
  console.log(completion.choices[0]?.message.content ?? '');

  const streamReceipt = createResponseReceipt();
  const stream = await createChatCompletion(
    { ...request, stream: true },
    { ...options, receipt: streamReceipt },
  );
  // Streamed text is provisional until the stream ends and the receipt verifies.
  for await (const chunk of stream) {
    process.stdout.write(chunk.choices[0]?.delta.content ?? '');
  }
  process.stdout.write('\n');
  const verifiedStream = await verifyResponse(streamReceipt);
  console.log(`Verified ${verifiedStream.signatureKind} streaming response.`);
}

await main();
