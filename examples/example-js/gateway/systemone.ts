import { readFile } from 'node:fs/promises';
import {
  InferenceClient,
  type SystemOneParams,
  typesafe,
} from '@nearai/inference-sdk';
import { signingAlgorithm } from '../utils/transport-options.ts';

async function main(): Promise<void> {
  const apiKey = process.env.NEARAI_API_KEY;
  const baseUrl =
    process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
  const model = process.env.NEARAI_MODEL;
  const signingAlgo = signingAlgorithm();
  const imagePath = process.env.NEARAI_IMAGE_PATH;

  if (!apiKey || !model) {
    throw new Error(
      'Set NEARAI_API_KEY and NEARAI_MODEL to your registered canonical System One model ID.',
    );
  }

  // The Node client verifies Gateway attestation and pins subsequent HTTPS
  // requests to its attested TLS key. System One does not support E2EE or OHTTP.
  const client = new InferenceClient({
    apiKey,
    baseUrl,
    signingAlgo,
    e2ee: false,
    ohttp: false,
  });
  let request: SystemOneParams = {
    model,
    state: {
      message: 'I was charged twice for my subscription. Please help.',
    },
    questions: {
      billing: { type: 'noul', instructions: 'Is this about billing?' },
      team: {
        type: 'choice',
        instructions: 'Which team should handle this?',
        criteria: {
          billing: 'Payments and subscriptions',
          support: 'Technical issues',
        },
      },
      urgency: {
        type: 'score',
        instructions: 'How urgent is this request?',
        criteria: ['Routine', 'Needs prompt attention', 'Critical'],
      },
    },
  };
  if (imagePath) {
    request = {
      model,
      state: { photo: '<photo>' },
      assets: { '<photo>': typesafe.image(await readFile(imagePath)) },
      questions: {
        region: { type: 'box', instructions: 'the main object in `photo`' },
      },
    };
  }
  const result = await client.systemOne(request, {
    signal: AbortSignal.timeout(120_000),
  });

  // decisionId comes from X-Generation-Id.
  // Verification hashes the exact bytes sent/received. Wait before acting on answers.
  const verified = await client.verifyResponse(result.decisionId);
  console.log(
    `Verified ${verified.signatureKind} receipt ${result.decisionId}.`,
  );
  console.log(
    JSON.stringify({ answers: result.answers, usage: result.usage }, null, 2),
  );
}

await main();
