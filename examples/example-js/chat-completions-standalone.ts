import {
  type AttestationVerificationResult,
  createChatCompletion,
  createPinnedTlsFetch,
  createResponseReceipt,
  fetchCompletionSignature,
  verifyDeployment,
  verifyResponse,
} from '@nearai/inference-sdk';

const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

type Connection = {
  apiKey: string;
  baseUrl: string;
  fetch: typeof fetch;
};

async function main(): Promise<void> {
  if (!API_KEY) throw new Error('NEARAI_API_KEY is required');

  const deployment = await verifyDeployment(MODEL, {
    baseUrl: BASE_URL,
    goldenMeasurements: true,
  });
  const { gateway, goldenMeasurements } = deployment;
  if (!goldenMeasurements)
    throw new Error('Missing Golden Measurements result');
  console.log(
    `Verified the Gateway and ${goldenMeasurements.models.length} model reports against Golden catalog ${goldenMeasurements.digest}.`,
  );

  if (gateway.tlsBinding.kind !== 'attested')
    throw new Error('Expected TLS-bound Gateway evidence');
  const connection = {
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    fetch: createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint),
  };

  await runNonStreamingExample(connection, deployment);
  await runStreamingExample(connection, deployment);
}

async function runNonStreamingExample(
  connection: Connection,
  { gateway, models, modelKey }: AttestationVerificationResult,
): Promise<void> {
  const receipt = createResponseReceipt();
  const completion = await createChatCompletion(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_completion_tokens: 1024,
    },
    { ...connection, modelKey, e2ee: true, receipt },
  );

  const verified = await verifyResponse(receipt, {
    ...connection,
    gateway,
    models,
  });
  console.log(`Verified ${verified.signatureKind} response.`);
  console.log(completion.choices[0]?.message.content ?? '');
}

async function runStreamingExample(
  connection: Connection,
  { gateway, models, modelKey }: AttestationVerificationResult,
): Promise<void> {
  const receipt = createResponseReceipt();
  const stream = await createChatCompletion(
    {
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      max_completion_tokens: 1024,
      stream: true,
    },
    { ...connection, modelKey, e2ee: true, receipt },
  );
  // Streamed text is provisional until the stream ends and the receipt verifies.
  for await (const chunk of stream) {
    process.stdout.write(chunk.choices[0]?.delta.content ?? '');
  }
  process.stdout.write('\n');

  // Fetch the signature separately so verification can run offline.
  const signature = await fetchCompletionSignature({
    ...connection,
    completionId: receipt.id,
    signingAlgo: gateway.signer.signingAlgo,
  });
  const verified = await verifyResponse(receipt, {
    signature,
    gateway,
    models,
  });
  console.log(`Verified ${verified.signatureKind} streaming response.`);
}

await main();
