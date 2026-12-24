import { InferenceClient } from '@nearai/inference-sdk';
import { choice, noul, score, TypeSafeClient } from '@typesafe-ai/sdk';

async function main(): Promise<void> {
  const apiKey = process.env.NEARAI_API_KEY;
  const baseUrl =
    process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
  const model = process.env.NEARAI_MODEL;

  if (!apiKey || !model) {
    throw new Error(
      'Set NEARAI_API_KEY and NEARAI_MODEL to your canonical System One model ID.',
    );
  }

  const inference = new InferenceClient({ apiKey, baseUrl });
  const gateway = new URL(inference.getBaseUrl());
  if (!gateway.pathname.endsWith('/v1/')) {
    throw new Error(
      'The System One example requires a NEAR base URL ending in /v1/.',
    );
  }
  const typesafe = new TypeSafeClient({
    apiKey,
    // TypeSafe appends /v1/systemone to the service root.
    baseURL: new URL('../', gateway).toString(),
    fetch: inference.fetch,
    compression: false,
    retry: { maxRetries: 0 },
    timeout: 120_000,
  });

  const { data, response } = await typesafe
    .systemOne({
      model,
      state: {
        message: 'I was charged twice for my subscription. Please help.',
      },
      questions: {
        billing: noul('Is this about billing?'),
        team: choice('Which team should handle this?', {
          billing: 'Payments and subscriptions',
          support: 'Technical issues',
        }),
        urgency: score('How urgent is this request?', [
          'Routine',
          'Needs prompt attention',
          'Critical',
        ]),
      },
    })
    .withResponse();

  // The NEAR receipt ID is distinct from the official SDK's requestId.
  const id = response.headers.get('x-generation-id');
  if (!id) throw new Error('Missing System One receipt ID.');
  const verified = await inference.verifyResponse(id);
  console.log(`Verified ${verified.signatureKind} receipt ${verified.id}.`);
  console.log(
    JSON.stringify({ answers: data.answers, usage: data.usage }, null, 2),
  );
}

await main();
