import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createDefaultGoldenMeasurementsVerifier,
  InferenceClient,
} from '../dist/node.js';
import { cases, requiredEnv } from './helpers.ts';

const baseUrl = requiredEnv('NEARAI_BASE_URL').replace(/\/+$/, '');
const { base_url: goldenBaseUrl, model } = cases.golden_measurements;

test(`golden/${model}`, {
  skip: baseUrl !== goldenBaseUrl,
  timeout: 180_000,
}, async () => {
  const client = new InferenceClient({
    baseUrl,
    goldenMeasurements: createDefaultGoldenMeasurementsVerifier(),
  });
  const result = await client.verify(model);
  const golden = result.goldenMeasurements;
  assert.ok(golden);
  assert.equal(golden.schemaVersion, 1);
  assert.match(golden.digest, /^[0-9a-f]{64}$/);
  assert.equal(golden.gateway.boot, 'verified');
  assert.ok(result.models.length > 0);
  assert.equal(golden.models.length, result.models.length);
  for (const report of golden.models) assert.equal(report.boot, 'verified');
});
