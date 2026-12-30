import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InferenceClient } from '@nearai/inference-sdk';
import { cases, requiredEnv, retryReceipt, selectedModels } from './helpers.ts';

for (const { id: model } of selectedModels('embeddings')) {
  for (const mode of cases.embeddings) {
    test(`embeddings/${mode.id}/${model}`, { timeout: 180_000 }, async (t) => {
      const client = new InferenceClient({
        apiKey: requiredEnv('NEARAI_API_KEY'),
        baseUrl: requiredEnv('NEARAI_BASE_URL'),
        signingAlgo: mode.signing_algo,
        e2ee: mode.e2ee,
      });
      const result = await client.embeddings.create(
        { model, input: ['hello', 'world'] },
        { signal: t.signal },
      );
      const indices = result.data.map((item) => item.index);
      indices.sort((a, b) => a - b);
      assert.deepEqual(indices, [0, 1]);
      for (const item of result.data) assert.ok(item.embedding.length);
      const id = result.id;
      assert.ok(id);
      const receipt = await retryReceipt(
        () => client.verifyResponse(id),
        t.signal,
      );
      assert.equal(receipt.id, id);
      assert.equal(receipt.signatureKind, mode.signature_kind);
      assert.equal(receipt.signature.signer.signingAlgo, mode.signing_algo);
    });
  }
}
