import { Buffer } from 'node:buffer';
import ed2curve from 'ed2curve';
import nacl from 'tweetnacl';
import {
  type CreateEmbeddingResponse,
  createEmbedding,
  createResponseReceipt,
  type EmbeddingCreateParams,
  InferenceClient,
  verifyDeployment,
  verifyResponse,
} from '../src/browser';
import { decryptE2eeBytesWithSharedSecret } from '../src/inference/e2ee';
import {
  buildE2eeV4RequestAad,
  E2EE_V4_FRAME_KIND_RESPONSE,
  encryptE2eeV4Blob,
} from '../src/inference/e2ee-v4';
import { decodeE2eeV4RequestFrame } from '../src/inference/e2ee-v4-frames';
import {
  baseUrl,
  chatRequest,
  createTestGateway,
  inferenceClientOptions,
  verifyDeploymentOptions,
  jsonResponse,
  keyHex,
  keyPair,
  model,
  type TestGateway,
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

type EmbeddingHandler = (request: Request) => Response | Promise<Response>;

function mockEmbeddings(
  gateway: TestGateway,
  respond: EmbeddingHandler,
  sign?: TestGateway['createProviderSignature'],
) {
  let signature: Record<string, string> | undefined;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === `/v1/signature/${id}` && signature)
      return jsonResponse(signature);
    if (path !== endpointPath) return gateway.fetch(request);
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

test('the client encrypts the full v4 input and verifies model signatures over the wire bytes', async () => {
  const gateway = createTestGateway();
  const params = {
    model,
    input: [[1, 2]],
    dimensions: 2,
  } satisfies EmbeddingCreateParams;
  mockEmbeddings(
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
          endpointPath,
          outerModel: model,
          outerStream: false,
        }),
        field: 'encrypted_request',
      });
      const frame = decodeE2eeV4RequestFrame(decrypted.plaintext);
      expect(JSON.parse(Buffer.from(frame.innerJsonBytes).toString())).toEqual({
        ...params,
        encoding_format: 'base64',
      });
      const encrypted_response = encryptE2eeV4Blob({
        payload: { ...list, id },
        replyKey,
        requestSharedSecret: decrypted.sharedSecret,
        requestNonce: frame.requestNonce,
        responseSalt: nacl.randomBytes(16),
        endpointPath,
        outerStream: false,
        frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
        chunkSeq: 0,
        isFinal: true,
      });
      return jsonResponse({ id, model, usage, encrypted_response });
    },
    gateway.createProviderSignature,
  );

  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2eeVersion: 4,
  });
  const result = (await client.embeddings.create(
    params,
  )) satisfies CreateEmbeddingResponse;
  expect(result.data[0].embedding).toEqual([1, -2]);
  expect(result.usage).toEqual(usage);
  if (!result.id) throw new Error('Missing receipt ID');
  await expect(client.verifyResponse(result.id)).resolves.toMatchObject({
    id,
    signatureKind: 'provider_tee',
  });
});

test('standalone float embeddings verify the Gateway receipt from the successful retry', async () => {
  const gateway = createTestGateway({ attestationSupported: false });
  const params = { model, input: 'hello', encoding_format: 'float' } as const;
  let attempts = 0;
  mockEmbeddings(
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

test('ignores a transport stream flag when reading an embedding list', async () => {
  const gateway = createTestGateway();
  mockEmbeddings(gateway, async () => jsonResponse(list));
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2ee: false,
  });
  const result = await client.embeddings.create(
    { model, input: 'hello' },
    { stream: true },
  );
  expect(result.data[0].embedding).toEqual([1, -2]);
});

test('explicit base64 stays encoded and a list without an ID has no receipt', async () => {
  const gateway = createTestGateway();
  const params = {
    model,
    input: ['hello'],
    encoding_format: 'base64',
  } satisfies EmbeddingCreateParams;
  mockEmbeddings(gateway, async (request) => {
    expect(await request.json()).toEqual(params);
    return jsonResponse(list);
  });
  const config = verifyDeploymentOptions(gateway);
  const deployment = await verifyDeployment(model, config);
  const receipt = createResponseReceipt();
  const result = await createEmbedding(params, {
    baseUrl,
    headers: config.headers,
    receipt,
  });
  expect(result.data[0].embedding).toBe(list.data[0].embedding);
  expect(result.id).toBeUndefined();
  await expect(
    verifyResponse(receipt, {
      baseUrl,
      headers: config.headers,
      gateway: deployment.gateway,
    }),
  ).rejects.toMatchObject({
    failure: { code: 'api.completion_not_found' },
  });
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
  ['an empty list', false, jsonResponse({ ...list, data: [] })],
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
  mockEmbeddings(gateway, () => response);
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
