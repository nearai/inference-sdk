import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InferenceClient as GenericInferenceClient } from '../dist/index.js';
import {
  InferenceClient,
  type SystemOneDecision,
  type SystemOneParams,
} from '../dist/node.js';
import { cases, requiredEnv, retryReceipt, selectedModels } from './helpers.ts';

const BASE_URL = `${requiredEnv('NEARAI_BASE_URL').replace(/\/+$/, '')}/`;
const API_KEY = requiredEnv('NEARAI_API_KEY');
const questions = {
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
} satisfies SystemOneParams['questions'];

const models = selectedModels('systemone');
for (const { id: model } of models) {
  const entries = cases.systemone.map((signingAlgo) => ({
    signingAlgo,
    generic: false,
  }));
  if (model === models[0]?.id)
    entries.push({ signingAlgo: 'ed25519', generic: true });
  for (const { signingAlgo, generic } of entries) {
    test(`systemone/${generic ? 'generic' : signingAlgo}/${model}`, {
      timeout: 180_000,
    }, async () => {
      const Client = generic ? GenericInferenceClient : InferenceClient;
      const client = new Client({
        maxRetries: 2,
        apiKey: API_KEY,
        baseUrl: BASE_URL,
        signingAlgo,
        e2ee: false,
      });
      const result = await client.systemOne({
        model,
        state: {
          message: 'I was charged twice for my subscription. Please help.',
        },
        questions,
      });
      assert.ok(
        result.decisionId,
        'Expected the X-Generation-Id receipt index',
      );
      const verified = await retryReceipt(() =>
        client.verifyResponse(result.decisionId),
      );
      assert.equal(verified.id, result.decisionId);
      assert.equal(verified.signatureKind, 'gateway');
      assert.equal(verified.signature.signer.signingAlgo, signingAlgo);
      assert.equal(
        verified.attestation.tlsBinding.kind,
        generic ? 'none' : 'attested',
      );
      assertAnswers(result);
    });
  }
}

function assertAnswers(response: SystemOneDecision<typeof questions>): void {
  // The provider may return a dated revision instead of the catalog alias.
  assert.ok(response.model);
  assert.ok(
    response.usage.input_tokens === null || response.usage.input_tokens >= 0,
  );
  assert.equal(response.answers.billing?.type, 'noul');
  assert.equal(response.answers.team?.type, 'choice');
  assert.equal(response.answers.urgency?.type, 'score');
  // Validate the response contract, not the model's probabilistic decision.
  if (response.answers.team.type === 'choice') {
    assert.ok(['billing', 'support'].includes(response.answers.team.choice));
  }
}
