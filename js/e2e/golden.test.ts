import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createDefaultGoldenMeasurementsVerifier,
  InferenceClient,
} from '../dist/node.js';
import { cases, requiredEnv, selectedModels } from './helpers.ts';

const baseUrl = requiredEnv('NEARAI_BASE_URL').replace(/\/+$/, '');
const model = selectedModels('chat').find((m) => m.provider === 'near');
assert.ok(model, 'Expected a NEAR Chat model for Golden Measurements');

test(`golden/${model.id}`, {
  skip: baseUrl !== cases.golden_base_url,
  timeout: 180_000,
}, async () => {
  const client = new InferenceClient({
    baseUrl,
    goldenMeasurements: createDefaultGoldenMeasurementsVerifier(),
  });
  const result = await client.verify(model.id);
  const golden = result.goldenMeasurements;
  assert.ok(golden);
  assert.equal(golden.schemaVersion, 1);
  assert.match(golden.digest, /^[0-9a-f]{64}$/);
  assert.equal(golden.gateway.boot, 'verified');
  assert.ok(result.models.length > 0);
  assert.equal(golden.models.length, result.models.length);
  for (const report of golden.models) assert.equal(report.boot, 'verified');
});
