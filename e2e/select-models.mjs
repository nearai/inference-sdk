import assert from 'node:assert/strict';
import fixedModels from './models.json' with { type: 'json' };

async function main() {
  assert.ok(process.env.NEARAI_BASE_URL, 'NEARAI_BASE_URL is required');
  const baseUrl = `${process.env.NEARAI_BASE_URL.replace(/\/+$/, '')}/`;
  const models = [];
  for (let offset = 0; ; ) {
    const url = new URL('model/list', baseUrl);
    url.searchParams.set('limit', '100');
    url.searchParams.set('offset', String(offset));
    const response = await fetch(url, { signal: AbortSignal.timeout(30_000) });
    assert.equal(response.status, 200, 'Model catalog request must succeed');
    const page = await response.json();
    assert.ok(Array.isArray(page.models), 'Expected a model catalog page');
    assert.ok(Number.isInteger(page.total), 'Expected a model catalog total');
    models.push(...page.models);
    offset += page.models.length;
    if (offset >= page.total) break;
    assert.ok(page.models.length > 0, 'Model catalog pagination made no progress');
  }

  const catalog = new Map(models.map(model => [model.modelId, model]));
  for (const { id, provider } of fixedModels) {
    const model = catalog.get(id);
    assert.ok(model, `Required E2E model is missing from the catalog: ${id}`);
    const { metadata } = model;
    assert.equal(
      metadata.providerType,
      provider === 'near' ? 'vllm' : provider,
      `Unexpected provider for E2E model: ${id}`,
    );
    if (provider === 'near' || provider === 'external') {
      assert.equal(
        metadata.attestationSupported,
        provider === 'near',
        `Unexpected attestation support for E2E model: ${id}`,
      );
    }
  }

  const endpoints = ['chat', 'responses', 'messages', 'systemone'];
  const selected = endpoints.flatMap(endpoint =>
    fixedModels.filter(model => model.endpoints.includes(endpoint))
      .map(({ id, provider, ephemeral, amd }) => ({
        id, provider, endpoint,
        ...(endpoint === 'chat' ? { ephemeral, amd } : {}),
      })),
  );
  console.log(JSON.stringify(selected));
}

await main();
