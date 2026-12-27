import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InferenceClient } from '@nearai/inference-sdk';
import { requiredEnv, retryReceipt, selectedModels } from './helpers.ts';

for (const { id: model } of selectedModels('images')) {
  test(`images/${model}`, { timeout: 180_000 }, async (t) => {
    const client = new InferenceClient({
      apiKey: requiredEnv('NEARAI_API_KEY'),
      baseUrl: requiredEnv('NEARAI_BASE_URL'),
      e2ee: true,
    });
    const result = await client.images.generate(
      { model, prompt: 'A small sailboat on a calm lake' },
      { signal: t.signal },
    );
    assert.equal(result.data?.length, 1);
    const id = result.id;
    assert.ok(id);
    const receipt = await retryReceipt(
      () => client.verifyResponse(id),
      t.signal,
    );
    assert.equal(receipt.id, id);
    assert.equal(receipt.signatureKind, 'provider_tee');
    assert.equal(receipt.signature.signer.signingAlgo, 'ed25519');
  });
}
