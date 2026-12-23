import {
  createChatCompletion,
  createResponseReceipt,
  verifyResponse,
} from '@nearai/inference-sdk';
import { transportOptions } from '../utils/transport-options.ts';

const apiKey = process.env.NEARAI_API_KEY;
if (!apiKey) throw new Error('NEARAI_API_KEY is required');

const model =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';
const options = {
  apiKey,
  baseUrl: process.env.NEARAI_BASE_URL,
  ...transportOptions(),
  e2ee: true,
  goldenMeasurements: true,
};
const request = {
  model,
  messages: [{ role: 'user' as const, content: 'Reply with the word ok.' }],
  max_completion_tokens: 1024,
};

const receipt = createResponseReceipt();
const completion = await createChatCompletion(request, { ...options, receipt });
const verified = await verifyResponse(receipt);
console.log(`Verified ${verified.signatureKind} response.`);
console.log(completion.choices[0]?.message.content ?? '');

const streamReceipt = createResponseReceipt();
const stream = await createChatCompletion(
  { ...request, stream: true },
  { ...options, receipt: streamReceipt },
);
for await (const chunk of stream) {
  process.stdout.write(chunk.choices[0]?.delta.content ?? '');
}
process.stdout.write('\n');
const verifiedStream = await verifyResponse(streamReceipt);
console.log(`Verified ${verifiedStream.signatureKind} streaming response.`);
