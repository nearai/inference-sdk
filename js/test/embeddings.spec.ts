import { Buffer } from 'node:buffer';
import ed2curve from 'ed2curve';
import nacl from 'tweetnacl';
import {
  createEmbedding,
  createResponseReceipt,
  type EmbeddingCreateParams,
  getSdkError,
  InferenceClient,
  verifyDeployment,
  verifyResponse,
} from '../src/browser';
import { decryptE2eeBytesWithSharedSecret } from '../src/encryption/classical';
import {
  buildE2eeV4RequestAad,
  encryptE2eeV4Blob,
} from '../src/encryption/v4/classical';
import { decodeE2eeV4RequestFrame } from '../src/encryption/v4/frames';
import { E2EE_V4_FRAME_KIND_RESPONSE } from '../src/encryption/v4/protocol';
import {
  baseUrl,
  chatRequest,
  createTestGateway,
  inferenceClientOptions,
  jsonResponse,
  keyHex,
  keyPair,
  model,
  type TestGateway,
  verifyDeploymentOptions,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

const endpointPath = '/v1/embeddings';
const id = 'emb-test';
const usage = { prompt_tokens: 2, total_tokens: 2 };
const list = {
  model,
  object: 'list',
  usage,
  data: [{ object: 'embedding', index: 0, embedding: 'AACAPwAAAMA=' }],
};

afterEach(() => jest.restoreAllMocks());

type BatchHandler = (request: Request) => Response | Promise<Response>;

function mockBatch(
  gateway: TestGateway,
  respond: BatchHandler,
  sign?: TestGateway['createProviderSignature'],
  pathToMock: string = endpointPath,
) {
  let signature: Record<string, string> | undefined;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === `/v1/signature/${id}` && signature)
      return jsonResponse(signature);
    if (path !== pathToMock) return gateway.fetch(request);
    gateway.expectRequestHeader(request);
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    const response = await respond(request.clone());
    if (sign && response.ok)
      signature = sign(
        new Uint8Array(await request.arrayBuffer()),
        new Uint8Array(await response.clone().arrayBuffer()),
      );
    return response;
  });
}

test.each(['/v1/embeddings', '/v1/images/generations'] as const)(
  '%s verifies encrypted v4 wire bytes with the decrypted result ID',
  async (path) => {
    const images = path === '/v1/images/generations';
    const prompt = { model, prompt: 'a sailboat' };
    const gateway = createTestGateway();
    const params = {
      model,
      input: [[1, 2]],
      dimensions: 2,
    } satisfies EmbeddingCreateParams;
    mockBatch(
      gateway,
      async (request) => {
        expect(gateway.state.modelAttestationModels).toEqual([model]);
        const keys = keyPair(2);
        expect(request.headers.get('x-encryption-version')).toBe('4');
        expect(request.headers.get('x-model-pub-key')).toBe(
          keyHex(keys.publicKey),
        );
        expect(request.headers.has('x-key-mode')).toBe(false);
        const outer = await request.json();
        expect(outer).toEqual({ model, encrypted_request: expect.any(String) });
        const replyKey = {
          signingAlgo: 'ed25519',
          publicKey: request.headers.get('x-client-pub-key') ?? '',
        } as const;
        const decrypted = decryptE2eeBytesWithSharedSecret({
          ciphertext: outer.encrypted_request,
          clientKeyPair: {
            signingAlgo: 'ed25519',
            publicKey: keyHex(keys.publicKey),
            x25519SecretKey: ed2curve.convertSecretKey(keys.secretKey),
          },
          associatedData: buildE2eeV4RequestAad({
            replyKey,
            endpointPath: path,
            outerModel: model,
            outerStream: false,
          }),
          field: 'encrypted_request',
        });
        const frame = decodeE2eeV4RequestFrame(decrypted.plaintext);
        expect(
          JSON.parse(Buffer.from(frame.innerJsonBytes).toString()),
        ).toEqual(images ? prompt : { ...params, encoding_format: 'base64' });
        const encrypted_response = encryptE2eeV4Blob({
          payload: images
            ? { id, created: 1, data: [{ b64_json: 'YQ==' }] }
            : { ...list, id },
          replyKey,
          requestSharedSecret: decrypted.sharedSecret,
          requestNonce: frame.requestNonce,
          responseSalt: nacl.randomBytes(16),
          endpointPath: path,
          outerStream: false,
          frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
          chunkSeq: 0,
          isFinal: true,
        });
        return jsonResponse({ id, model, usage, encrypted_response });
      },
      gateway.createProviderSignature,
      path,
    );

    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2eeVersion: 4,
    });
    const result = images
      ? await client.images.generate(prompt)
      : await client.embeddings.create(params);
    expect(result).toMatchObject(
      images
        ? { data: [{ b64_json: 'YQ==' }] }
        : { data: [{ embedding: [1, -2] }], usage },
    );
    expect(result.id).toBe(id);
    await expect(client.verifyResponse(result.id)).resolves.toMatchObject({
      id,
      signatureKind: 'provider_tee',
    });
  },
);

test('a malformed second embedding leaves the ID available for a corrected response', async () => {
  const gateway = createTestGateway();
  let attempts = 0;
  mockBatch(gateway, () => {
    const data = ++attempts === 1 ? [...list.data, null] : list.data;
    return jsonResponse({ ...list, id, data });
  });
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2ee: false,
  });
  const send = () => client.embeddings.create({ model, input: 'hello' });
  await expect(send().catch(getSdkError)).resolves.toMatchObject({
    failure: { code: 'api.invalid_response' },
  });
  expect((await send()).id).toBe(id);
  expect(attempts).toBe(2);
});

test('standalone float embeddings verify the Gateway receipt from the successful retry', async () => {
  const gateway = createTestGateway({ attestationSupported: false });
  const params = { model, input: 'hello', encoding_format: 'float' } as const;
  let attempts = 0;
  mockBatch(
    gateway,
    async (request) => {
      expect(await request.json()).toEqual(params);
      if (++attempts === 1)
        return new Response('retry', {
          status: 503,
          headers: { 'retry-after-ms': '1' },
        });
      return jsonResponse({
        ...list,
        id,
        data: [{ object: 'embedding', index: 0, embedding: [1, -2] }],
      });
    },
    gateway.createGatewaySignature,
  );

  const config = verifyDeploymentOptions(gateway);
  const deployment = await verifyDeployment(model, config);
  const receipt = createResponseReceipt();
  const { data: result } = await createEmbedding(params, {
    baseUrl,
    headers: config.headers,
    maxRetries: 1,
    receipt,
  }).withResponse();
  expect(result.data[0].embedding).toEqual([1, -2]);
  expect(result.id).toBe(id);
  expect(attempts).toBe(2);
  await expect(
    verifyResponse(receipt, {
      baseUrl,
      headers: config.headers,
      gateway: deployment.gateway,
    }),
  ).resolves.toMatchObject({
    id,
    signatureKind: 'gateway',
  });
});

test('truncated OHTTP embeddings do not retain a receipt', async () => {
  const gateway = createTestGateway();
  const endpoint = await createOhttpEndpoint({
    signingKey: keyPair(1),
    truncateResponse: true,
    fetch: async (input, init) => {
      const request = new Request(input, init);
      if (new URL(request.url).pathname !== endpointPath)
        return gateway.fetch(request);
      return jsonResponse({ ...list, id });
    },
  });
  jest.spyOn(globalThis, 'fetch').mockImplementation(endpoint.fetch);
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2ee: false,
    ohttp: true,
    signingAlgo: 'ed25519',
  });
  const response = await client.fetch(
    new URL('embeddings', baseUrl),
    chatRequest({ input: 'hello' }),
  );
  endpoint.finishResponse();
  await expect(response.arrayBuffer()).rejects.toMatchObject({
    failure: { code: 'ohttp.decryption_failed' },
  });
  await expect(client.verifyResponse(id)).rejects.toMatchObject({
    failure: { code: 'api.completion_not_found' },
  });
  expect(endpoint.requests.some((r) => r.url.includes('/v1/signature/'))).toBe(
    false,
  );
});

test('explicit base64 stays encoded and exposes the receipt ID', async () => {
  const receipt = createResponseReceipt();
  const result = await createEmbedding(
    { model, input: ['hello'], encoding_format: 'base64' },
    { baseUrl, receipt, fetch: async () => jsonResponse({ ...list, id }) },
  );
  expect(result.data[0].embedding).toBe(list.data[0].embedding);
  expect(result.id).toBe(id);
  expect(receipt.id).toBe(id);
});

test('standalone E2EE requires a supplied key before sending input', () => {
  const fetch = jest.fn();
  expect(() =>
    createEmbedding({ model, input: 'hello' }, { fetch, e2ee: true }),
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

test.each([
  [
    'a missing body',
    false,
    new Response(null, {
      status: 204,
      headers: { 'content-type': 'application/json' },
    }),
  ],
  ['an empty list', false, jsonResponse({ ...list, id, data: [] })],
  ['a missing ID', false, jsonResponse(list)],
  ['a blank ID', false, jsonResponse({ ...list, id: '  ' })],
  ['an empty ID', false, jsonResponse({ ...list, id: '' })],
  ['a null ID', false, jsonResponse({ ...list, id: null })],
  ['a numeric ID', false, jsonResponse({ ...list, id: 1 })],
  ['a non-JSON content type', false, new Response(JSON.stringify(list))],
  [
    'a stream in response to an encrypted request',
    true,
    new Response('data: [DONE]\n\n', {
      headers: { 'content-type': 'text/event-stream' },
    }),
  ],
] as const)('rejects %s', async (_, e2ee, response) => {
  const gateway = createTestGateway();
  mockBatch(gateway, () => response);
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2eeVersion: 4,
    e2ee,
  });
  const result = client.fetch(
    new URL('embeddings', baseUrl),
    chatRequest({ input: 'hello' }),
  );
  await expect(result.then((res) => res.json())).rejects.toMatchObject({
    failure: { code: 'api.invalid_response' },
  });
});

test.each([
  { e2ee: true, e2eeVersion: 3, stream: false },
  { e2ee: true, e2eeVersion: 4, modelKeyMode: 'ephemeral', stream: false },
  { e2ee: true, e2eeVersion: 4, stream: true },
  { e2ee: false, stream: true },
] as const)(
  'rejects unsupported embedding mode %# before preflight',
  async ({ stream, ...options }) => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('unexpected fetch'));
    const client = new InferenceClient({ baseUrl, ...options });
    await expect(
      client.fetch(
        new URL('embeddings', baseUrl),
        chatRequest({ input: 'hello', stream }),
      ),
    ).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: stream ? 'stream' : 'e2ee' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  },
);
