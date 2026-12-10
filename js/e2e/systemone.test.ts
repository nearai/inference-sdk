import assert from 'node:assert/strict';
import { test } from 'node:test';
import type * as typesafe from '@typesafe-ai/sdk';
import { InferenceClient as GenericInferenceClient } from '../dist/index.js';
import { InferenceClient, type SystemOneDecision } from '../dist/node.js';
import { requiredEnv, retryReceipt, selectedModels } from './helpers.ts';

const BASE_URL = `${requiredEnv('NEARAI_BASE_URL').replace(/\/+$/, '')}/`;
const API_KEY = requiredEnv('NEARAI_API_KEY');
// The selector chooses a hosted Jev deployment, which has Gateway receipts.
const MODEL = selectedModels('systemone').find(
  (entry) => entry.provider === 'external',
)?.id;
assert.ok(MODEL, 'Expected a hosted Jev model for System One tests');
const REQUEST = {
  model: MODEL,
  state: { message: 'I was charged twice for my subscription. Please help.' },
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
} satisfies typesafe.SystemOneRequest;

for (const signingAlgo of ['ed25519', 'ecdsa'] as const) {
  test(`Node client verifies Jev decisions with ${signingAlgo}`, {
    timeout: 180_000,
  }, async () => {
    const client = new InferenceClient({
      maxRetries: 2,
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      signingAlgo,
      e2ee: false,
    });
    // create() verifies Gateway evidence and pins TLS before sending the decision.
    const result = await client.systemOne(REQUEST);
    assert.ok(result.decisionId, 'Expected the X-Generation-Id receipt index');
    const verified = await retryReceipt(() =>
      client.verifyResponse(result.decisionId),
    );
    assert.equal(verified.id, result.decisionId);
    assert.equal(verified.signatureKind, 'gateway');
    assert.equal(verified.signature.signer.signingAlgo, signingAlgo);
    assert.equal(verified.attestation.tlsBinding.kind, 'attested');
    assertAnswers(result);
  });
}

test('Generic client verifies Jev decisions without peer TLS binding', {
  timeout: 180_000,
}, async () => {
  const client = new GenericInferenceClient({
    maxRetries: 2,
    apiKey: API_KEY,
    baseUrl: BASE_URL,
  });
  const result = await client.systemOne(REQUEST);
  const verified = await retryReceipt(() =>
    client.verifyResponse(result.decisionId),
  );
  assert.equal(verified.id, result.decisionId);
  assert.equal(verified.signatureKind, 'gateway');
  assert.equal(verified.attestation.tlsBinding.kind, 'none');
  assertAnswers(result);
});

function assertAnswers(
  response: SystemOneDecision<typeof REQUEST.questions>,
): void {
  // The provider may return a dated revision instead of the catalog alias.
  assert.ok(response.model);
  assert.equal(response.answers.billing?.type, 'noul');
  assert.equal(response.answers.team?.type, 'choice');
  assert.equal(response.answers.urgency?.type, 'score');
  assert.ok(
    response.usage.input_tokens === null || response.usage.input_tokens >= 0,
  );
  // Validate the response contract, not the model's probabilistic decision.
  if (response.answers.team.type === 'choice') {
    assert.ok(['billing', 'support'].includes(response.answers.team.choice));
  }
}
