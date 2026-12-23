import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InferenceClient } from '@nearai/inference-sdk';
import { requiredEnv, selectedModels } from './helpers.ts';

for (const { id: model } of selectedModels('embeddings')) {
  test(`embeddings/ed25519/${model}`, { timeout: 180_000 }, async (t) => {
    const client = new InferenceClient({
      apiKey: requiredEnv('NEARAI_API_KEY'),
      baseUrl: requiredEnv('NEARAI_BASE_URL'),
      maxRetries: 2,
      signingAlgo: 'ed25519',
      e2ee: false,
      ohttp: false,
    });
    const result = await client.embeddings.create(
      { model, input: 'hello', encoding_format: 'float' },
      { signal: t.signal },
    );
    assert.equal(result.data.length, 1);
    assert.ok(result.data[0].embedding.length > 0);
    if ('id' in result) assert.ok(typeof result.id === 'string' && result.id);
  });
}
