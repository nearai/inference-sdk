import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, copyFile, readFile, writeFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const expected = [
  { id: 'z-ai/glm-5.3-flash', provider: 'near', endpoint: 'chat' },
  { id: 'Qwen/Qwen3.8-27B', provider: 'near', endpoint: 'chat' },
  { id: 'moonshotai/kimi-k3', provider: 'chutes', endpoint: 'chat' },
  { id: 'openai/gpt-6.1-sol', provider: 'external', endpoint: 'chat' },
  { id: 'z-ai/glm-5.3-flash', provider: 'near', endpoint: 'responses' },
  { id: 'openai/gpt-6.1-sol', provider: 'external', endpoint: 'responses' },
  { id: 'anthropic/claude-sonnet-5-5', provider: 'external', endpoint: 'messages' },
  { id: 'typesafe/jev-1.13', provider: 'external', endpoint: 'systemone' },
];
// Stable fixtures exercise the selector independently of the production IDs.
const fixtureConfig = [...new Set(expected.map(m => m.id))].map(id => ({
  id,
  provider: expected.find(m => m.id === id).provider,
  endpoints: expected.filter(m => m.id === id).map(m => m.endpoint),
}));
const model = (modelId, providerType) => ({
  modelId,
  inputCostPerToken: { amount: 1, scale: 6 },
  outputCostPerToken: { amount: 1, scale: 6 },
  metadata: {
    providerType,
    attestationSupported: providerType === 'vllm',
  },
});
const catalog = [
  model('z-ai/glm-5.3-flash', 'vllm'),
  model('Qwen/Qwen3.8-27B', 'vllm'),
  model('moonshotai/kimi-k3', 'chutes'),
  model('openai/gpt-6.1-sol', 'external'),
  model('anthropic/claude-sonnet-5-5', 'external'),
  model('typesafe/jev-1.13', 'external'),
];
const alternatives = [
  model('near/alternative-a', 'vllm'),
  model('near/alternative-b', 'vllm'),
  model('chutes/alternative', 'chutes'),
  model('openai/alternative', 'external'),
  model('anthropic/alternative', 'external'),
  model('typesafe/alternative', 'external'),
];

async function runSelector(t, models = catalog, {
  pageSize = 100, config = fixtureConfig,
} = {}) {
  const root = await mkdtemp(join(tmpdir(), 'sdk-model-selection-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await copyFile(new URL('./select-models.mjs', import.meta.url), join(root, 'select-models.mjs'));
  await writeFile(join(root, 'models.json'), JSON.stringify(config));
  const requests = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    requests.push(url);
    const offset = Number(url.searchParams.get('offset'));
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ models: models.slice(offset, offset + pageSize), total: models.length }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const { stdout } = await exec(process.execPath, [join(root, 'select-models.mjs')], {
    env: {
      ...process.env,
      NEARAI_BASE_URL: `http://127.0.0.1:${server.address().port}/v1`,
    },
  });
  return { result: JSON.parse(stdout), requests };
}

function withMetadata(id, metadata) {
  return catalog.map(m => m.modelId === id
    ? { ...m, metadata: { ...m.metadata, ...metadata } } : m);
}

test('validates the fixed Chat, Responses, Messages and System One matrix', async t => {
  const { result, requests } = await runSelector(t);
  assert.deepEqual(result, expected);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].pathname, '/v1/model/list');
});

test('selects every configured model when an endpoint has multiple models', async t => {
  const extra = [
    { id: 'openai/alternative', provider: 'external', endpoints: ['responses'] },
    { id: 'anthropic/alternative', provider: 'external', endpoints: ['messages'] },
    { id: 'typesafe/alternative', provider: 'external', endpoints: ['systemone'] },
  ];
  const { result } = await runSelector(t, [...catalog, ...alternatives], { config: [...fixtureConfig, ...extra] });
  for (const { id, endpoints: [endpoint] } of extra) {
    const ids = expected.filter(m => m.endpoint === endpoint).map(m => m.id);
    assert.deepEqual(result.filter(m => m.endpoint === endpoint).map(m => m.id), [...ids, id]);
  }
});

test('encrypted Chat covers automatic and explicit verification for both versions', async () => {
  const { chat } = JSON.parse(await readFile(new URL('./live-cases.json', import.meta.url), 'utf8'));
  const encrypted = chat.filter(mode => mode.e2ee);
  assert.ok(encrypted.some(mode => mode.version === undefined), 'exercise the default E2EE version');
  for (const version of [3, 4]) {
    const modes = encrypted.filter(mode => (mode.version ?? 4) === version);
    assert.deepEqual(new Set(modes.map(mode => mode.verify_first)), new Set([true, false]), `E2EE v${version}`);
  }
});

test('only opted-in Chat entries select ephemeral cases', async t => {
  const config = fixtureConfig.map(m =>
    m.endpoints.includes('chat') && m.endpoints.includes('responses') && m.provider === 'near'
      ? { ...m, ephemeral: true }
      : m,
  );
  const { result } = await runSelector(t, catalog, { config });
  assert.deepEqual(result.filter(m => m.ephemeral), [{ ...expected[0], ephemeral: true }]);
});

test('ephemeral Chat uses E2EE v4 with both signing algorithms and Ed25519 over OHTTP', async () => {
  const { chat } = JSON.parse(await readFile(new URL('./live-cases.json', import.meta.url), 'utf8'));
  const ephemeral = chat.filter(mode => mode.model_key_mode === 'ephemeral');
  assert.equal(new Set(chat.map(mode => mode.id)).size, chat.length);
  assert.ok(ephemeral.every(mode => mode.e2ee && mode.version === 4));
  assert.deepEqual(new Set(ephemeral.map(mode => mode.verify_first)), new Set([true, false]));
  assert.deepEqual(new Set(ephemeral.map(mode => [mode.signing_algo, mode.ohttp])), new Set([
    ['ed25519', false], ['ecdsa', false], ['ed25519', true],
  ]));
});

test('the production model configuration preserves required endpoint and provider coverage', async t => {
  const config = JSON.parse(await readFile(new URL('./models.json', import.meta.url), 'utf8'));
  const models = config.map(({ id, provider }) => model(id, provider === 'near' ? 'vllm' : provider));
  const { result } = await runSelector(t, models, { config });
  assert.deepEqual(result.map(({ endpoint, provider }) => `${endpoint}:${provider}`), [
    'chat:near', 'chat:near', 'chat:near', 'chat:external',
    'responses:near', 'responses:external', 'messages:external', 'systemone:external',
  ]);
  const ephemeral = result.filter(m => m.ephemeral);
  assert.ok(ephemeral.length > 0);
  assert.ok(ephemeral.every(m => m.endpoint === 'chat' && m.provider === 'near'));
  assert.equal(new Set(config.map(m => m.id)).size, config.length);
  const amd = result.filter(m => m.amd);
  assert.ok(amd.length > 0);
  assert.ok(amd.every(m => m.endpoint === 'chat' && m.provider === 'near'));
  for (const { id, endpoints } of config) {
    assert.deepEqual(result.filter(m => m.id === id).map(m => m.endpoint).sort(), [...endpoints].sort());
  }
});

test('catalog order, prices, reasoning flags and additional models do not change selection', async t => {
  const expensiveReasoningModels = catalog.map(m => ({
    ...m,
    inputCostPerToken: { amount: 999, scale: 6 },
    outputCostPerToken: { amount: 999, scale: 6 },
    metadata: { ...m.metadata, supportedFeatures: ['reasoning'] },
  }));
  const { result } = await runSelector(t, [...alternatives, ...expensiveReasoningModels].reverse());
  assert.deepEqual(result, expected);
});

test('selection does not require price metadata', async t => {
  const { result } = await runSelector(t, catalog.map(({ modelId, metadata }) => ({ modelId, metadata })));
  assert.deepEqual(result, expected);
});

test('loads each catalog page once to validate the fixed models', async t => {
  const { result, requests } = await runSelector(t, [...catalog].reverse(), { pageSize: 2 });
  assert.deepEqual(result, expected);
  assert.deepEqual(requests.map(url => url.searchParams.get('offset')), ['0', '2', '4']);
});

for (const { modelId } of catalog) {
  test(`fails when ${modelId} is missing instead of substituting another model`, async t => {
    const models = [...catalog.filter(m => m.modelId !== modelId), ...alternatives];
    await assert.rejects(runSelector(t, models), error =>
      error.stderr.includes(`Required E2E model is missing from the catalog: ${modelId}`),
    );
  });
}

test('rejects provider changes that would alter the fixed coverage', async t => {
  for (const id of ['z-ai/glm-5.3-flash', 'moonshotai/kimi-k3', 'openai/gpt-6.1-sol']) {
    await assert.rejects(runSelector(t, withMetadata(id, { providerType: 'tinfoil' })), /Unexpected provider for E2E model/);
  }
});

test('requires NEAR attestation and external Gateway-only models', async t => {
  for (const [id, attestationSupported] of [
    ['z-ai/glm-5.3-flash', false],
    ['z-ai/glm-5.3-flash', 'false'],
    ['z-ai/glm-5.3-flash', 1],
    ['openai/gpt-6.1-sol', true],
    ['openai/gpt-6.1-sol', undefined],
    ['openai/gpt-6.1-sol', null],
    ['anthropic/claude-sonnet-5-5', true],
    ['typesafe/jev-1.13', true],
  ]) {
    await assert.rejects(runSelector(t, withMetadata(id, { attestationSupported })), /Unexpected attestation support for E2E model/);
  }
});
