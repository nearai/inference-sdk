import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InferenceClient } from '../dist/node.js';
import { requiredEnv, retryReceipt, selectedModels } from './helpers.ts';

for (const { id: model } of selectedModels('embeddings')) {
  test(`embeddings/${model}`, { timeout: 180_000 }, async (t) => {
    const client = new InferenceClient({
      apiKey: requiredEnv('NEARAI_API_KEY'),
      baseUrl: requiredEnv('NEARAI_BASE_URL'),
      e2ee: true,
      signingAlgo: 'ml-dsa-65',
    });
    const result = await client.embeddings.create(
      { model, input: ['hello', 'world'] },
      { signal: t.signal },
    );
    assert.equal(result.data.length, 2);
    for (const item of result.data) assert.ok(item.embedding.length);
    const id = result.id;
    assert.ok(id);
    const receipt = await retryReceipt(
      () => client.verifyResponse(id),
      t.signal,
    );
    assert.equal(receipt.id, id);
    assert.equal(receipt.signature.kind, 'provider_tee');
    assert.equal(receipt.signature.signer.signingAlgo, 'ml-dsa-65');
  });
}
