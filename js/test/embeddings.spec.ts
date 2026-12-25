import ed2curve from 'ed2curve';
import nacl from 'tweetnacl';
import {
  type CreateEmbeddingResponse,
  type EmbeddingCreateParams,
  InferenceClient,
} from '../src';
import { decryptE2eeBytesWithSharedSecret } from '../src/core/e2ee';
import {
  buildE2eeV4RequestAad,
  decodeE2eeV4RequestFrame,
  E2EE_V4_FRAME_KIND_RESPONSE,
  encryptE2eeV4Blob,
} from '../src/core/e2ee-v4';
import {
  baseUrl,
  createTestGateway,
  inferenceClientOptions,
  jsonResponse,
  keyPair,
  model,
} from './inference-client-fixtures';

const endpointPath = '/v1/embeddings';
const usage = { prompt_tokens: 2, total_tokens: 2 };
afterEach(() => jest.restoreAllMocks());

test('embeddings encrypt the full request, decode the default encoding and verify the model receipt over wire bytes', async () => {
  const gateway = createTestGateway({
    providerType: 'vllm',
    attestationSupported: true,
  });
  let malformed = true;
  let receipt: Record<string, string>;
  let signatureRequests = 0;
  const id = 'emb-test';
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === `/v1/signature/${id}`) {
      signatureRequests++;
      return jsonResponse(receipt);
    }
    if (path !== endpointPath) return gateway.fetch(request);
    gateway.expectRequestHeader(request);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    expect(request.headers.get('x-encryption-version')).toBe('4');
    const wire = Buffer.from(await request.arrayBuffer());
    const outer = JSON.parse(wire.toString());
    expect(outer).toEqual({ model, encrypted_request: expect.any(String) });
    const keys = keyPair(2);
    const replyKey = {
      signingAlgo: 'ed25519',
      publicKey: request.headers.get('x-client-pub-key') ?? '',
    } as const;
    const decrypted = decryptE2eeBytesWithSharedSecret({
      ciphertext: outer.encrypted_request,
      clientKeyPair: {
        signingAlgo: 'ed25519',
        publicKey: Buffer.from(keys.publicKey).toString('hex'),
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
      model,
      input: [[1, 2]],
      dimensions: 2,
      encoding_format: 'base64',
    });
    const encrypted_response = encryptE2eeV4Blob({
      payload: {
        id,
        model,
        object: 'list',
        usage,
        data: malformed
          ? [null]
          : [{ object: 'embedding', index: 0, embedding: 'AACAPwAAAMA=' }],
      },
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
    const raw = JSON.stringify({ id, model, usage, encrypted_response });
    receipt = gateway.createProviderSignature(wire, Buffer.from(raw));
    return new Response(raw, {
      headers: { 'content-type': 'application/json' },
    });
  });
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2eeVersion: 4,
  });
  const params = {
    model,
    input: [[1, 2]],
    dimensions: 2,
  } satisfies EmbeddingCreateParams;
  await expect(
    client
      .fetch(new URL('embeddings', baseUrl), {
        method: 'POST',
        body: JSON.stringify({ ...params, encoding_format: 'base64' }),
      })
      .then((response) => response.json()),
  ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
  malformed = false;
  const result = (await client.embeddings.create(params, {
    maxRetries: 1,
  })) satisfies CreateEmbeddingResponse;
  expect(result.data[0].embedding).toEqual([1, -2]);
  expect(result.usage.total_tokens).toBe(2);
  if (!result.id) throw new Error('Missing receipt ID');
  await expect(client.verifyResponse(result.id)).resolves.toMatchObject({
    id,
    signatureKind: 'provider_tee',
  });
  expect(signatureRequests).toBe(1);
});

test('plaintext OpenAI lists can omit id and preserve explicit base64', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const request = new Request(input, init);
    if (new URL(request.url).pathname !== endpointPath)
      return gateway.fetch(request);
    expect(await request.json()).toEqual({
      model,
      input: ['hello'],
      encoding_format: 'base64',
    });
    return jsonResponse({
      object: 'list',
      model,
      usage,
      data: [{ object: 'embedding', index: 0, embedding: 'AACAPw==' }],
    });
  });
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2ee: false,
  });
  const result = await client.embeddings.create({
    model,
    input: ['hello'],
    encoding_format: 'base64',
  });
  const encoded: string = result.data[0].embedding;
  expect(encoded).toBe('AACAPw==');
  expect(result.usage.total_tokens).toBe(2);
  expect(result.id).toBeUndefined();
});

test.each([
  [
    false,
    new Response(null, {
      status: 204,
      headers: { 'content-type': 'application/json' },
    }),
  ],
  [false, jsonResponse({ data: [] })],
  [false, new Response('{"data":[{}]}')],
  [
    true,
    new Response('data: [DONE]\n\n', {
      headers: { 'content-type': 'text/event-stream' },
    }),
  ],
] as const)(
  'rejects invalid embedding response %# (e2ee=%s)',
  async (e2ee, response) => {
    const gateway = createTestGateway({
      providerType: 'vllm',
      attestationSupported: true,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (new URL(request.url).pathname !== endpointPath)
        return gateway.fetch(request);
      return response;
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2eeVersion: 4,
      e2ee,
    });
    const result = client.fetch(new URL('embeddings', baseUrl), {
      method: 'POST',
      body: JSON.stringify({ model, input: 'hello' }),
    });
    await expect(result.then((res) => res.json())).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
  },
);

test('unsupported embedding modes fail before preflight', async () => {
  const fetch = jest.spyOn(globalThis, 'fetch');
  for (const { stream, ...options } of [
    { e2eeVersion: 3, stream: false },
    { e2eeVersion: 4, modelKeyMode: 'ephemeral', stream: false },
    { e2eeVersion: 4, stream: true },
  ] as const) {
    const client = new InferenceClient({ baseUrl, e2ee: true, ...options });
    await expect(
      client.fetch(new URL('embeddings', baseUrl), {
        method: 'POST',
        body: JSON.stringify({
          model,
          input: 'hello',
          stream,
        }),
      }),
    ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
  }
  expect(fetch).not.toHaveBeenCalled();
});

test('an invalid entry does not reserve a plaintext receipt ID', async () => {
  const gateway = createTestGateway();
  const valid = { embedding: [1, 2] };
  const id = 'retry-id';
  let malformed = true;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    const request = new Request(input, options);
    if (new URL(request.url).pathname !== endpointPath)
      return gateway.fetch(request);
    return jsonResponse({ id, data: malformed ? [valid, null] : [valid] });
  });
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2ee: false,
  });
  const send = () =>
    client
      .fetch(new URL(endpointPath, baseUrl), {
        method: 'POST',
        body: JSON.stringify({ model, input: ['hello'] }),
      })
      .then((r) => r.json());
  await expect(send()).rejects.toMatchObject({
    failure: { code: 'api.invalid_response' },
  });
  malformed = false;
  await expect(send()).resolves.toMatchObject({ id, data: [valid] });
});
