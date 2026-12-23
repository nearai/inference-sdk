import inputs from '../../test-fixtures/cloud-api-inputs.json';
import catalog from '../../test-fixtures/model-catalog.json';
import list from '../../test-fixtures/model-list.json';
import * as browser from '../src/browser';
import { resolveCloudApiOptions } from '../src/cloud-api/connection';
import { getModelAttestationCapabilities } from '../src/cloud-api/models';
import * as node from '../src/node';
import {
  createTestGateway,
  inferenceClientOptions,
} from './inference-client-fixtures';

const [entry] = catalog.models;
const model = entry.modelId;

function mockResponses(...bodies: unknown[]) {
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('Unexpected request'));
  for (const body of bodies) fetch.mockResolvedValueOnce(Response.json(body));
  return fetch;
}

function invalidResponse(path: string) {
  return { failure: { code: 'api.invalid_response', details: { path } } };
}

afterEach(() => jest.restoreAllMocks());

test.each([
  { runtime: 'browser', sdk: browser },
  { runtime: 'Node', sdk: node },
])(
  '$runtime standalone and client queries make the same GETs without preflight',
  async ({ sdk }) => {
    const options = {
      baseUrl: 'https://gateway.test/v1///',
      apiKey: 'test',
      headers: { 'Api-Key': 'fallback', 'x-tenant': 'example' },
    };
    const page = { limit: 1, offset: 0 };
    const fetch = mockResponses(list, catalog, entry, list, catalog, entry);
    const client = new sdk.InferenceClient({ ...options, e2ee: true });
    const standalone = [
      await sdk.listModels(options),
      await sdk.listModelCatalog({ ...options, ...page }),
      await sdk.retrieveModel({ ...options, model }),
    ];
    expect(standalone).toStrictEqual([list, catalog, entry]);
    expect([
      await client.models.list(),
      await client.models.listCatalog(page),
      await client.models.retrieve(model),
    ]).toStrictEqual(standalone);

    const requests = fetch.mock.calls.map(
      ([input, init]) => new Request(input, init),
    );
    const urls = [
      'https://gateway.test/v1/models',
      'https://gateway.test/v1/model/list?limit=1&offset=0',
      'https://gateway.test/v1/model/example%2Fmodel',
    ];
    expect(requests.map((request) => request.url)).toEqual([...urls, ...urls]);
    for (const { method, headers } of requests) {
      expect(method).toBe('GET');
      expect(headers.get('authorization')).toBe('Bearer test');
      expect(headers.has('api-key')).toBe(false);
      expect(headers.get('x-tenant')).toBe('example');
    }
  },
);

test('standalone queries use custom fetch and preserve Api-Key without a configured key', async () => {
  const globalFetch = mockResponses();
  const result = await browser.listModels({
    headers: { 'Api-Key': 'custom' },
    fetch: async (input, init) => {
      const { headers } = new Request(input, init);
      expect(headers.get('api-key')).toBe('custom');
      expect(headers.has('authorization')).toBe(false);
      return Response.json(list);
    },
  });
  expect(result).toStrictEqual(list);
  expect(globalFetch).not.toHaveBeenCalled();
});

test('ignores unknown and null fields but preserves nulls in provider configuration', async () => {
  const item = {
    ...list.data[0],
    name: null,
    pricing: { ...list.data[0].pricing, input_cache_read: null },
  };
  const metadata = { ...entry.metadata, providerConfig: { region: null } };
  const raw = {
    ...entry,
    cacheReadCostPerToken: null,
    extra: true,
    metadata: { ...metadata, modelIcon: null, extra: true },
    inputCostPerToken: { ...entry.inputCostPerToken, extra: true },
  };
  mockResponses(
    { ...list, data: [item] },
    { ...catalog, models: [raw], extra: true },
    raw,
  );
  const expected = { ...entry, metadata };
  expect(await browser.listModels()).toStrictEqual(list);
  expect(await browser.listModelCatalog()).toStrictEqual({
    ...catalog,
    models: [expected],
  });
  expect(await browser.retrieveModel({ model })).toStrictEqual(expected);
});

test.each(inputs.invalid_path_ids)(
  'rejects model path %j before fetching',
  async (model) => {
    const fetch = mockResponses();
    const invalid = {
      failure: {
        code: 'api.invalid_input',
        details: {
          field: 'model',
          reason: model ? 'unsupported_value' : 'missing_model',
        },
      },
    };
    await expect(browser.retrieveModel({ model })).rejects.toMatchObject(
      invalid,
    );
    await expect(
      new node.InferenceClient().models.retrieve(model),
    ).rejects.toMatchObject(invalid);
    await expect(
      new browser.InferenceClient().verifyDeployment(model),
    ).rejects.toMatchObject(invalid);
    expect(fetch).not.toHaveBeenCalled();
  },
);

test('rejects null entries in model string arrays at their wire paths', async () => {
  const item = list.data[0];
  const architecture = { ...item.architecture, inputModalities: [null] };
  const metadata = { ...entry.metadata, aliases: [null] };
  const badEntry = { ...entry, metadata };
  mockResponses(
    { ...list, data: [{ ...item, supported_features: ['tools', null] }] },
    { ...list, data: [{ ...item, architecture }] },
    { ...catalog, models: [badEntry] },
  );
  await expect(browser.listModels()).rejects.toMatchObject(
    invalidResponse('data[0].supported_features[1]'),
  );
  await expect(browser.listModels()).rejects.toMatchObject(
    invalidResponse('data[0].architecture.inputModalities[0]'),
  );
  await expect(browser.listModelCatalog()).rejects.toMatchObject(
    invalidResponse('models[0].metadata.aliases[0]'),
  );
});

test('reports empty IDs at their position in each response', async () => {
  const badEntry = { ...entry, modelId: '' };
  mockResponses(
    { ...list, data: [...list.data, { ...list.data[0], id: '' }] },
    badEntry,
  );
  await expect(browser.listModels()).rejects.toMatchObject(
    invalidResponse('data[1].id'),
  );
  await expect(browser.retrieveModel({ model })).rejects.toMatchObject(
    invalidResponse('modelId'),
  );
});

test('catalog queries require complete pricing while attestation reads only capability fields', async () => {
  const incomplete = {
    ...entry,
    inputCostPerToken: { amount: 1000, scale: 9 },
  };
  mockResponses({ ...catalog, models: [incomplete] }, incomplete, {
    ...incomplete,
    metadata: { ...incomplete.metadata, AttestationSupported: false },
  });
  await expect(browser.listModelCatalog()).rejects.toMatchObject(
    invalidResponse('models[0].inputCostPerToken.currency'),
  );
  await expect(browser.retrieveModel({ model })).rejects.toMatchObject(
    invalidResponse('inputCostPerToken.currency'),
  );
  const cloud = resolveCloudApiOptions({});
  expect(await getModelAttestationCapabilities(cloud, model)).toStrictEqual({
    providerType: 'vllm',
    attestationSupported: true,
  });
});

test('preflight reads fresh Gateway metadata after public model retrieval', async () => {
  const gateway = createTestGateway();
  mockResponses({
    ...entry,
    metadata: { ...entry.metadata, attestationSupported: false },
  }).mockImplementation(gateway.fetch);
  const client = new browser.InferenceClient(inferenceClientOptions(gateway));
  const result = await client.models.retrieve(model);
  expect(result.metadata.attestationSupported).toBe(false);
  const verified = await client.verifyDeployment(model);
  expect(gateway.state.metadataModels).toEqual([model]);
  expect(verified.models).toHaveLength(1);
});
