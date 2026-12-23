import * as browser from '../src/browser';
import * as node from '../src/node';
import {
  baseUrl,
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  mockNodeGatewayAttestation,
  model,
} from './inference-client-fixtures';
import { decisionGateway, officialRequest } from './systemone-fixtures';

const body = {
  model,
  messages: [{ role: 'user' as const, content: 'hello JSON' }],
};
afterEach(() => jest.restoreAllMocks());

test.each([
  { runtime: 'browser', sdk: browser },
  { runtime: 'Node', sdk: node },
])(
  '$runtime binds Gateway and model reports to fresh nonces',
  async ({ sdk, runtime }) => {
    const gateway = createTestGateway();
    const { headers } = inferenceClientOptions(gateway);
    const pins =
      runtime === 'Node' ? mockNodeGatewayAttestation({ gateway }) : [];
    const send = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(gateway.fetch);
    const report = await sdk.fetchGatewayAttestation({ baseUrl, headers });
    expect(report.clientBinding.nonce).toBe(report.attestation.nonce);
    expect(pins).toEqual(runtime === 'Node' ? [true] : []);
    const { attestations, clientBinding } = await sdk.fetchModelAttestations({
      model,
      baseUrl,
      headers,
      fetch: gateway.fetch,
    });
    expect(attestations).toHaveLength(1);
    expect(attestations[0].nonce).toBe(clientBinding.nonce);
    expect(send).toHaveBeenCalledTimes(runtime === 'Node' ? 0 : 1);
  },
);

test('standalone preflight checks the Gateway and runs the model policy after GPU verification', async () => {
  const gateway = createTestGateway({ includeGpuEvidence: true });
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const options = inferenceClientOptions(gateway);
  const gatewayDeployment = jest.fn();
  const modelDeployment = jest.fn();
  const nvidia = jest.fn();
  const result = await browser.verifyDeployment(model, {
    ...options,
    gatewayVerification: {
      ...options.gatewayVerification,
      policy: { deployment: gatewayDeployment },
    },
    modelVerification: {
      verifiers: { cpu: { intel: gateway.tdxQuoteVerifier }, gpu: { nvidia } },
      policy: { gpuEvidence: 'required', deployment: modelDeployment },
    },
  });
  expect(gatewayDeployment).toHaveBeenCalledWith(result.gateway.deployment);
  expect(nvidia).toHaveBeenCalledTimes(1);
  expect(modelDeployment).toHaveBeenCalledWith({
    model,
    deployment: result.models[0].deployment,
  });
  expect(nvidia.mock.invocationCallOrder[0]).toBeLessThan(
    modelDeployment.mock.invocationCallOrder[0],
  );
});

test('preflight verifies without inference and does not authorize a later call', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const removed = new Error('deployment removed');
  const goldenMeasurements = jest
    .fn<
      ReturnType<browser.GoldenMeasurementsVerifier>,
      Parameters<browser.GoldenMeasurementsVerifier>
    >()
    .mockResolvedValueOnce({
      schemaVersion: 1,
      digest: 'ab'.repeat(32),
      publishedAt: '2025-02-01T00:00:00Z',
      gateway: { boot: 'verified', mrKms: 'verified' },
      models: [{ boot: 'verified', mrKms: 'verified' }],
    })
    .mockRejectedValueOnce(removed);
  const options = { ...inferenceClientOptions(gateway), goldenMeasurements };
  const deployment = await browser.verifyDeployment(model, options);
  expect(deployment.goldenMeasurements?.models).toHaveLength(1);
  expect(gateway.state.completionRequests).toBe(0);
  await expect(
    browser.createChatCompletion(body, options),
  ).rejects.toMatchObject({ cause: removed });
  expect(gateway.state.gatewayAttestationRequests).toBe(2);
  expect(gateway.state.modelAttestationRequests).toBe(2);
  expect(goldenMeasurements).toHaveBeenCalledTimes(2);
  expect(gateway.state.completionRequests).toBe(0);
});

test('standalone preflight keeps the verified Gateway when model evidence is missing', async () => {
  const gateway = createTestGateway({ attestationSupported: false });
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const options = inferenceClientOptions(gateway);
  await expect(browser.verifyDeployment(model, options)).rejects.toMatchObject({
    failure: { code: 'policy.model_attestation_required' },
    partialResult: {
      gateway: { report: { nonce: expect.any(String) } },
      models: [],
      verifiedAt: expect.any(Number),
    },
  });
  expect(gateway.state.gatewayAttestationRequests).toBe(1);
  expect(gateway.state.modelAttestationRequests).toBe(0);
  expect(gateway.state.completionRequests).toBe(0);
});

test.each<[browser.PreflightOptions, string]>([
  // @ts-expect-error A plain JavaScript caller can pass this combination.
  [{ ohttp: true, signingAlgo: 'ecdsa' }, 'signingAlgo'],
  [{ modelKeyMode: 'ephemeral' }, 'modelKeyMode'],
  [{ modelKeyMode: 'ephemeral', e2ee: true, e2eeVersion: 3 }, 'modelKeyMode'],
])(
  'rejects incompatible options %j before client or standalone preflight',
  async (options, field) => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('unexpected fetch'));
    const error = expect.objectContaining({
      failure: expect.objectContaining({
        code: 'api.invalid_input',
        details: expect.objectContaining({
          field,
          reason: 'unsupported_value',
        }),
      }),
    });
    expect(() => new browser.InferenceClient(options)).toThrow(error);
    await expect(browser.verifyDeployment(model, options)).rejects.toThrow(
      error,
    );
    expect(fetch).not.toHaveBeenCalled();
  },
);

test('the browser entry rejects an explicit request for TLS binding before I/O', async () => {
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected fetch'));
  const options = {
    gatewayVerification: { includeSpkiFingerprint: true },
  } as unknown as browser.PreflightOptions;
  await expect(browser.verifyDeployment(model, options)).rejects.toMatchObject({
    failure: {
      code: 'api.invalid_input',
      details: { field: 'gatewayVerification.includeSpkiFingerprint' },
    },
  });
  expect(fetch).not.toHaveBeenCalled();
});

test('Node preflight requests the TLS peer and rejects a mismatched binding', async () => {
  const gateway = createTestGateway();
  const pins = mockNodeGatewayAttestation({
    gateway,
    peerSpkiFingerprint: '11'.repeat(32),
  });
  const send = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unbound request'));
  await expect(
    node.verifyDeployment(model, inferenceClientOptions(gateway)),
  ).rejects.toMatchObject({
    failure: { code: 'binding.spki_fingerprint_mismatch' },
  });
  expect(pins).toEqual([true]);
  expect(send).not.toHaveBeenCalled();
});

test.each([
  { runtime: 'browser', sdk: browser },
  { runtime: 'Node', sdk: node },
])(
  '$runtime verifies encrypted JSON and SSE in reverse order with separate receipts',
  async ({ sdk, runtime }) => {
    const gateway = createTestGateway();
    const fetch = createSignatureFetch(gateway);
    if (runtime === 'Node') mockNodeGatewayAttestation({ gateway });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fetch);
    const config = inferenceClientOptions(gateway);
    const options = {
      ...config,
      gatewayVerification: {
        ...config.gatewayVerification,
        includeSpkiFingerprint: false as const,
      },
    };
    const receipt = sdk.createResponseReceipt();
    const second = sdk.createResponseReceipt();
    const json = sdk.createChatCompletion(
      body,
      { ...options, receipt },
      { headers: { 'x-test-call': 'json' } },
    );
    const streaming = sdk.createChatCompletion(
      { ...body, stream: true },
      { ...options, receipt: second },
    );
    expect(() =>
      sdk.createChatCompletion(body, { ...options, receipt }),
    ).toThrow(sdk.ApiError);
    const { data, response } = await json.withResponse();
    expect(response.status).toBe(200);
    expect(data.choices[0].message.content).toBe('hello client');
    const stream = await streaming;
    let id: string | undefined;
    for await (const chunk of stream) id = chunk.id;
    expect(id).toBeDefined();
    expect(id).not.toBe(data.id);
    for (const [record, expected] of [
      [second, id],
      [receipt, data.id],
    ] as const) {
      await expect(sdk.verifyResponse(record)).resolves.toMatchObject({
        id: expected,
        signatureKind: 'provider_tee',
      });
    }
    const requests = gateway.state.completionRequestsSeen;
    expect(requests).toHaveLength(2);
    expect(requests.some((r) => r.headers.get('x-test-call') === 'json')).toBe(
      true,
    );
    for (const { body: sent } of requests) {
      expect(sent).not.toHaveProperty('receipt');
      expect(sent).not.toHaveProperty('gatewayVerification');
      expect(JSON.stringify(sent)).not.toContain('hello JSON');
    }
  },
);

test.each([true, false])(
  'consumes a stream without keeping a receipt (E2EE %s)',
  async (e2ee) => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const stream = await browser.createChatCompletion(
      { ...body, stream: true },
      { ...inferenceClientOptions(gateway), e2ee },
    );
    let text = '';
    for await (const chunk of stream)
      text += chunk.choices[0]?.delta.content ?? '';
    expect(text).toContain(e2ee ? 'hello' : 'plaintext');
    expect(gateway.state.completionRequests).toBe(1);
  },
);

test('one receipt follows the successful retry of a Chat request', async () => {
  const gateway = createTestGateway();
  const send = createSignatureFetch(gateway);
  let attempts = 0;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const req = new Request(input, init);
    if (new URL(req.url).pathname.endsWith('/chat/completions') && !attempts++)
      return new Response('retry', {
        status: 503,
        headers: { 'retry-after-ms': '1' },
      });
    return send(req);
  });
  const receipt = browser.createResponseReceipt();
  const response = await browser
    .createChatCompletion(body, {
      ...inferenceClientOptions(gateway),
      maxRetries: 1,
      receipt,
    })
    .asResponse();
  const { id } = await response.json();
  await expect(browser.verifyResponse(receipt)).resolves.toMatchObject({ id });
  expect(attempts).toBe(2);
  expect(gateway.state.completionRequests).toBe(1);
});

test('System One keeps its typed response and verifies the signed decision', async () => {
  const fixture = decisionGateway({});
  jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
  const receipt = browser.createResponseReceipt();
  const result = await browser.systemOne(officialRequest, {
    ...inferenceClientOptions(fixture.gateway),
    e2ee: false,
    receipt,
  });
  expect(result.decisionId).toBeTruthy();
  await expect(browser.verifyResponse(receipt)).resolves.toMatchObject({
    id: result.decisionId,
  });
  expect(fixture.requests).toHaveLength(1);
});
