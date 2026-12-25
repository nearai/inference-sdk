import * as browser from '../src/browser';
import * as node from '../src/node';
import {
  baseUrl,
  createSignatureFetch,
  createTestGateway,
  keyHex,
  keyPair,
  mockNodeGatewayAttestation,
  model,
  verifyDeploymentOptions,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';
import { decisionGateway, officialRequest } from './systemone-fixtures';

const body = {
  model,
  messages: [{ role: 'user' as const, content: 'hello JSON' }],
};
afterEach(() => jest.restoreAllMocks());

test.each([true, false])(
  'rejects response framing that conflicts with stream=%s before recording a receipt',
  async (stream) => {
    const fetch = jest.fn(async () =>
      stream
        ? Response.json({ id: 'unexpected' })
        : new Response('data: {"id":"unexpected"}\n\ndata: [DONE]\n\n', {
            headers: { 'Content-Type': 'text/event-stream' },
          }),
    );
    const receipt = browser.createResponseReceipt();
    const error = await browser
      .createChatCompletion(
        { ...body, stream },
        { baseUrl, apiKey: 'test', receipt, fetch, maxRetries: 1 },
      )
      .catch(browser.getSdkError);
    expect(error).toMatchObject({ failure: { code: 'api.invalid_response' } });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(() => receipt.id).toThrow();
  },
);

test.each([
  { runtime: 'browser', sdk: browser },
  { runtime: 'Node', sdk: node },
])(
  '$runtime binds Gateway and model reports to fresh nonces',
  async ({ sdk, runtime }) => {
    const gateway = createTestGateway();
    const { headers } = verifyDeploymentOptions(gateway);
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
  const options = verifyDeploymentOptions(gateway);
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

test.each([false, true])(
  'Chat with only an API key sends a single POST (stream %s)',
  async (stream) => {
    const gateway = createTestGateway({
      expectedRequestHeader: { name: 'authorization', value: 'Bearer test' },
    });
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(gateway.fetch);
    const response = await node.createChatCompletion(
      { ...body, stream },
      { apiKey: 'test' },
    );
    if ('choices' in response) {
      expect(response.choices[0].message.content).toBe('plaintext response');
    } else {
      let text = '';
      for await (const chunk of response)
        text += chunk.choices[0]?.delta.content ?? '';
      expect(text).toBe('plaintext response');
    }
    expect(fetch).toHaveBeenCalledTimes(1);
    const http = fetch.mock.calls[0][0] as Request;
    expect(http.method).toBe('POST');
    expect(new URL(http.url).pathname).toBe('/v1/chat/completions');
    expect(http.headers.has('x-model-pub-key')).toBe(false);
  },
);

test('a supplied key pins plaintext routing without a deployment lookup', async () => {
  const gateway = createTestGateway();
  const modelKey = {
    signingAlgo: 'ed25519' as const,
    publicKey: keyHex(keyPair(2).publicKey),
  };
  const { headers } = verifyDeploymentOptions(gateway);
  const fetch = jest.fn(gateway.fetch);
  const result = await browser.createChatCompletion(body, {
    baseUrl,
    headers,
    fetch,
    modelKey: {
      ...modelKey,
      publicKey: `0x${modelKey.publicKey.toUpperCase()}`,
    },
  });
  expect(result.choices[0].message.content).toBe('plaintext response');
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(
    gateway.state.completionRequestsSeen[0].headers.get('x-model-pub-key'),
  ).toBe(modelKey.publicKey);
});

test('E2EE without a key fails before any request', () => {
  const fetch = jest.fn();
  expect(() =>
    browser.createChatCompletion(body, { e2ee: true, fetch }),
  ).toThrow(
    expect.objectContaining({
      failure: expect.objectContaining({
        code: 'api.invalid_input',
        details: expect.objectContaining({ field: 'modelKey' }),
      }),
    }),
  );
  expect(fetch).not.toHaveBeenCalled();
});

test('standalone preflight accepts Gateway-only deployments by default', async () => {
  const gateway = createTestGateway({ attestationSupported: false });
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const result = await browser.verifyDeployment(
    model,
    verifyDeploymentOptions(gateway),
  );
  expect(result.models).toHaveLength(0);
  expect(result.modelKey).toBeUndefined();
  expect(gateway.state.modelAttestationRequests).toBe(0);
});

test.each([
  { goldenMeasurements: true },
  { modelKeyMode: 'ephemeral' as const },
])('preflight requires model evidence for %j', async (options) => {
  const gateway = createTestGateway({ attestationSupported: false });
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  await expect(
    browser.verifyDeployment(model, {
      ...verifyDeploymentOptions(gateway),
      ...options,
    }),
  ).rejects.toMatchObject({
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

test('OHTTP requires Ed25519 for client and standalone preflight', async () => {
  // @ts-expect-error A plain JavaScript caller can pass this combination.
  const options: browser.VerifyDeploymentOptions = {
    ohttp: true,
    signingAlgo: 'ecdsa',
  };
  const error = expect.objectContaining({
    failure: expect.objectContaining({
      code: 'api.invalid_input',
      details: expect.objectContaining({ field: 'signingAlgo' }),
    }),
  });
  expect(() => new browser.InferenceClient(options)).toThrow(error);
  await expect(browser.verifyDeployment(model, options)).rejects.toThrow(error);
});

test.each([
  { modelKeyMode: 'ephemeral' as const },
  { modelKeyMode: 'ephemeral' as const, e2ee: true, e2eeVersion: 3 as const },
])('sending with ephemeral keys requires E2EE v4: %j', (options) => {
  const error = expect.objectContaining({
    failure: expect.objectContaining({
      code: 'api.invalid_input',
      details: expect.objectContaining({ field: 'modelKeyMode' }),
    }),
  });
  expect(() => new browser.InferenceClient(options)).toThrow(error);
  expect(() => browser.createChatCompletion(body, options)).toThrow(error);
});

test('the browser entry rejects an explicit request for TLS binding before I/O', async () => {
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected fetch'));
  const options = {
    gatewayVerification: { includeSpkiFingerprint: true },
  } as unknown as browser.VerifyDeploymentOptions;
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
    node.verifyDeployment(model, verifyDeploymentOptions(gateway)),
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
    const config = verifyDeploymentOptions(gateway);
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
      });
    const deployment = await sdk.verifyDeployment(model, {
      ...config,
      goldenMeasurements,
      gatewayVerification: {
        ...config.gatewayVerification,
        includeSpkiFingerprint: false as const,
      },
    });
    const { headers } = config;
    const options = {
      baseUrl,
      headers,
      modelKey: deployment.modelKey,
      e2ee: true,
      e2eeVersion: 3 as const,
    };
    const evidence = {
      baseUrl,
      headers,
      gateway: deployment.gateway,
      models: deployment.models,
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
      expect(record.id).toBe(expected);
      await expect(sdk.verifyResponse(record, evidence)).resolves.toMatchObject(
        {
          id: expected,
          signatureKind: 'provider_tee',
        },
      );
    }
    expect(goldenMeasurements).toHaveBeenCalledTimes(1);
    expect(gateway.state.metadataModels).toEqual([model]);
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);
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
    const fetch = jest.fn(gateway.fetch);
    const { headers } = verifyDeploymentOptions(gateway);
    const modelKey = {
      signingAlgo: 'ed25519' as const,
      publicKey: keyHex(keyPair(2).publicKey),
    };
    const stream = await browser.createChatCompletion(
      { ...body, stream: true },
      { baseUrl, headers, fetch, e2ee, e2eeVersion: 3, modelKey },
    );
    let text = '';
    for await (const chunk of stream)
      text += chunk.choices[0]?.delta.content ?? '';
    expect(text).toContain(e2ee ? 'hello' : 'plaintext');
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(gateway.state.completionRequests).toBe(1);
  },
);

test('only inference uses the caller-supplied OHTTP transport', async () => {
  const gateway = createTestGateway();
  const endpoint = await createOhttpEndpoint({
    fetch: createSignatureFetch(gateway),
    signingKey: keyPair(1),
  });
  jest.spyOn(globalThis, 'fetch').mockImplementation(endpoint.fetch);
  const config = verifyDeploymentOptions(gateway);
  const deployment = await browser.verifyDeployment(model, {
    ...config,
    ohttp: true,
    signingAlgo: 'ed25519',
  });
  const keyConfig = deployment.ohttpKeyConfig;
  if (!keyConfig) throw new Error('Expected an authenticated OHTTP key');
  const receipt = browser.createResponseReceipt();
  const { headers } = config;
  const result = await browser.createChatCompletion(body, {
    baseUrl,
    headers,
    receipt,
    modelKey: deployment.modelKey,
    e2ee: true,
    e2eeVersion: 3,
    fetch: browser.createOhttpFetch({
      baseUrl,
      keyConfig,
      fetch: endpoint.fetch,
    }),
  });
  await browser.verifyResponse(receipt, { baseUrl, headers, ...deployment });
  const paths = endpoint.requests.map((r) => new URL(r.url).pathname);
  expect(paths.slice(-2)).toEqual(['/ohttp', `/v1/signature/${result.id}`]);
  expect(gateway.state.gatewayAttestationRequests).toBe(1);
});

test('standalone retries keep the supplied ephemeral key', async () => {
  const modelKey = {
    signingAlgo: 'ed25519' as const,
    publicKey: keyHex(keyPair(2).publicKey),
  };
  const seen: Request[] = [];
  const fetch: typeof globalThis.fetch = async (input, init) => {
    seen.push(new Request(input, init));
    return Response.json(
      { error: { code: 'stale_model_key' } },
      {
        status: 409,
        headers: { 'retry-after-ms': '1' },
      },
    );
  };
  await expect(
    browser.createChatCompletion(body, {
      apiKey: 'test',
      fetch,
      modelKey,
      e2ee: true,
      modelKeyMode: 'ephemeral',
      maxRetries: 1,
    }),
  ).rejects.toMatchObject({ status: 409 });
  expect(seen).toHaveLength(2);
  for (const req of seen) {
    expect(new URL(req.url).pathname).toBe('/v1/chat/completions');
    expect(req.headers.get('x-model-pub-key')).toBe(modelKey.publicKey);
    expect(req.headers.get('x-key-mode')).toBe('ephemeral');
    expect(req.headers.get('x-encryption-version')).toBe('4');
  }
});

test('an unpinned receipt matches the signer of the successful Chat retry', async () => {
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
  const config = verifyDeploymentOptions(gateway);
  const deployment = await browser.verifyDeployment(model, config);
  const receipt = browser.createResponseReceipt();
  const response = await browser
    .createChatCompletion(body, {
      baseUrl,
      headers: config.headers,
      maxRetries: 1,
      receipt,
    })
    .asResponse();
  const { id } = await response.json();
  await expect(
    browser.verifyResponse(receipt, {
      baseUrl,
      headers: config.headers,
      ...deployment,
    }),
  ).resolves.toMatchObject({ id });
  await expect(
    browser.verifyResponse(receipt, {
      baseUrl,
      headers: config.headers,
      gateway: deployment.gateway,
    }),
  ).rejects.toMatchObject({ failure: { code: 'signature.kind_mismatch' } });
  expect(attempts).toBe(2);
  expect(gateway.state.completionRequests).toBe(1);
});

test('System One keeps its typed response and verifies the signed decision', async () => {
  const fixture = decisionGateway({});
  jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
  const config = verifyDeploymentOptions(fixture.gateway);
  const { gateway } = await browser.verifyDeployment(model, config);
  const receipt = browser.createResponseReceipt();
  const result = await browser.systemOne(officialRequest, {
    baseUrl,
    headers: config.headers,
    receipt,
  });
  expect(result.decisionId).toBeTruthy();
  await expect(
    browser.verifyResponse(receipt, {
      baseUrl,
      headers: config.headers,
      gateway,
    }),
  ).resolves.toMatchObject({
    id: result.decisionId,
  });
  expect(fixture.requests).toHaveLength(1);
});
