import { choice, noul, score } from '@typesafe-ai/sdk';
import {
  createVerifiedSystemOneClients,
  receiptId,
} from '../utils/systemone.ts';
import { signingAlgorithm } from '../utils/transport-options.ts';

async function main(): Promise<void> {
  const apiKey = process.env.NEARAI_API_KEY;
  const baseUrl =
    process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
  const model = process.env.NEARAI_MODEL;
  const signingAlgo = signingAlgorithm();

  if (!apiKey || !model) {
    throw new Error(
      'Set NEARAI_API_KEY and NEARAI_MODEL to your canonical System One model ID.',
    );
  }

  const { inference, typesafe } = createVerifiedSystemOneClients({
    apiKey,
    baseUrl,
    signingAlgo,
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
  const id = receiptId(response);
  const verified = await inference.verifyResponse(id);
  console.log(`Verified ${verified.signatureKind} receipt ${verified.id}.`);
  console.log(
    JSON.stringify({ answers: data.answers, usage: data.usage }, null, 2),
  );
}

await main();
