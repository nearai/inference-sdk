import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApiError, VerificationError } from '@nearai/inference-sdk';
import { retryReceipt, selectedModels } from './helpers.ts';

const unavailable = () =>
  new ApiError({
    code: 'api.completion_signature_unavailable',
    details: { providerErrorCode: 'not_ready', providerMessage: 'not ready' },
  });

test('a pending receipt can recover within five lookups', async () => {
  let lookups = 0;
  const result = await retryReceipt(
    async () => {
      if (++lookups < 3) throw unavailable();
      return 'verified';
    },
    async () => undefined,
  );
  assert.equal(result, 'verified');
  assert.equal(lookups, 3);
});

test('an unavailable receipt stops after five lookups', async () => {
  let lookups = 0;
  const error = unavailable();
  await assert.rejects(
    retryReceipt(
      async () => {
        lookups++;
        throw error;
      },
      async () => undefined,
    ),
    { failure: error.failure },
  );
  assert.equal(lookups, 5);
});

test('a signature 404 does not start a second HTTP retry cycle', async () => {
  const error = new ApiError({
    code: 'api.http_status',
    details: { resource: 'completion_signature', status: 404 },
    retryable: true,
  });
  await assert.rejects(
    retryReceipt(
      async () => {
        throw error;
      },
      async () => assert.fail('HTTP retries belong to the SDK'),
    ),
    { failure: error.failure },
  );
});

test('verification failures are not retried', async () => {
  let lookups = 0;
  const error = new VerificationError({
    code: 'signature.payload_mismatch',
    details: { source: 'signed_payload', reason: 'text_mismatch' },
  });
  await assert.rejects(
    retryReceipt(
      async () => {
        lookups++;
        throw error;
      },
      async () => {
        assert.fail('must not back off');
      },
    ),
    { failure: error.failure },
  );
  assert.equal(lookups, 1);
});

test('a test deadline prevents receipt lookup and cancels propagation backoff', async () => {
  const reason = new Error('deadline');
  let calls = 0;
  await assert.rejects(
    retryReceipt(async () => {
      calls++;
      return 'unused';
    }, AbortSignal.abort(reason)),
    { message: reason.message },
  );
  assert.equal(calls, 0);
  const controller = new AbortController();
  await assert.rejects(
    retryReceipt(async () => {
      calls++;
      queueMicrotask(() => controller.abort(reason));
      throw unavailable();
    }, controller.signal),
    { name: 'AbortError' },
  );
  assert.equal(calls, 1);
});

test('routes mixed model selections by endpoint', (t) => {
  const chat = { id: 'external/chat', provider: 'external', endpoint: 'chat' };
  const embedding = {
    id: 'near/embedding',
    provider: 'near',
    endpoint: 'embeddings',
  };
  const decision = {
    id: 'typesafe/jev',
    provider: 'external',
    endpoint: 'systemone',
  };
  const previous = process.env.NEARAI_E2E_MODELS;
  t.after(() => {
    if (previous === undefined) delete process.env.NEARAI_E2E_MODELS;
    else process.env.NEARAI_E2E_MODELS = previous;
  });
  const message = {
    id: 'anthropic/text',
    provider: 'external',
    endpoint: 'messages',
  };
  process.env.NEARAI_E2E_MODELS = JSON.stringify([
    decision,
    chat,
    embedding,
    message,
  ]);

  assert.deepEqual(selectedModels('chat'), [chat]);
  assert.deepEqual(selectedModels('systemone'), [decision]);
  assert.deepEqual(selectedModels('embeddings'), [embedding]);
  assert.deepEqual(selectedModels('messages'), [message]);
});
