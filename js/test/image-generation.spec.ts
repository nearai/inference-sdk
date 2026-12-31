import ed2curve from 'ed2curve';
import nacl from 'tweetnacl';
import {
  type ImageGenerateParams,
  type ImagesResponse,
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
  keyHex,
  keyPair,
  model,
  type TestGateway,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

const endpointPath = '/v1/images/generations';
const url = new URL(endpointPath, baseUrl);
const id = 'img-test';
const params = {
  model,
  prompt: 'A small sailboat on a calm lake',
  size: '1024x1024',
} satisfies ImageGenerateParams;
const image = { created: 123, data: [{ b64_json: 'c2FpbA==' }] };
const init = {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(params, null, 2),
};

afterEach(() => jest.restoreAllMocks());

function imageFetch(
  gateway: TestGateway,
  respond: (request: Request) => Response | Promise<Response>,
  sign = gateway.createProviderSignature,
): typeof globalThis.fetch {
  let signature: Record<string, string>;
  return async (input, opts) => {
    const request = new Request(input, opts);
    const path = new URL(request.url).pathname;
    if (path === `/v1/signature/${id}`) return jsonResponse(signature);
    if (path !== endpointPath) return gateway.fetch(request);
    gateway.expectRequestHeader(request);
    const response = await respond(request.clone());
    signature = sign(
      new Uint8Array(await request.arrayBuffer()),
      new Uint8Array(await response.clone().arrayBuffer()),
    );
    return response;
  };
}

test.each([false, true])(
  'encrypts the prompt and verifies the model receipt over wire bytes (OHTTP %s)',
  async (ohttp) => {
    const gateway = createTestGateway();
    let malformed = true;
    const fetch = imageFetch(gateway, async (request) => {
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
      expect(JSON.parse(Buffer.from(frame.innerJsonBytes).toString())).toEqual(
        params,
      );
      const encrypted_response = encryptE2eeV4Blob({
        payload: {
          ...image,
          id,
          data: malformed ? [...image.data, null] : image.data,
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
      return jsonResponse({ id, model, encrypted_response });
    });
    const send = ohttp
      ? (await createOhttpEndpoint({ signingKey: keyPair(1), fetch })).fetch
      : fetch;
    jest.spyOn(globalThis, 'fetch').mockImplementation(send);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2eeVersion: 4,
      ohttp,
      signingAlgo: 'ed25519',
    });
    await expect(
      client.fetch(url, init).then((response) => response.json()),
    ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
    malformed = false;
    const result: ImagesResponse = await client.images.generate(params, {
      maxRetries: 1,
    });
    expect(result.data).toEqual(image.data);
    expect(result.id).toBe(id);
    await expect(client.verifyResponse(id)).resolves.toMatchObject({
      id,
      signatureKind: 'provider_tee',
    });
  },
);

test.each([true, false])(
  'returns a URL with an optional Gateway receipt (ID present %s)',
  async (withId) => {
    const gateway = createTestGateway({ attestationSupported: false });
    const body = { ...params, response_format: 'url' } as const;
    const result = {
      created: 123,
      data: [{ url: 'https://example.com/image.png' }],
    };
    jest.spyOn(globalThis, 'fetch').mockImplementation(
      imageFetch(
        gateway,
        async (request) => {
          expect(await request.json()).toEqual(body);
          return jsonResponse(withId ? { ...result, id } : result);
        },
        gateway.createGatewaySignature,
      ),
    );
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: false,
    });
    const response = await client.images.generate(body);
    expect(response.data).toEqual(result.data);
    if (withId)
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        id,
        signatureKind: 'gateway',
      });
    else expect(response.id).toBeUndefined();
  },
);

test('preserves plaintext request bytes and pins the verified model key', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(
    imageFetch(gateway, async (request) => {
      expect(await request.text()).toBe(init.body);
      expect(request.headers.get('x-model-pub-key')).toBe(
        keyHex(keyPair(2).publicKey),
      );
      return jsonResponse({ ...image, id });
    }),
  );
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2ee: false,
  });
  const response = await client.fetch(url, init);
  await response.json();
  await expect(client.verifyResponse(id)).resolves.toMatchObject({
    id,
    signatureKind: 'provider_tee',
  });
});

test.each([
  { e2ee: true, e2eeVersion: 3, stream: false },
  { e2ee: true, e2eeVersion: 4, modelKeyMode: 'ephemeral', stream: false },
  { e2ee: false, stream: true },
] as const)(
  'rejects unsupported image mode %# before preflight',
  async ({ stream, ...options }) => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('unexpected request'));
    const client = new InferenceClient({ baseUrl, ...options });
    await expect(
      client.fetch(url, {
        ...init,
        body: JSON.stringify({ ...params, stream }),
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: stream ? 'stream' : 'e2ee' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  },
);

test.each([
  jsonResponse({ data: [] }),
  jsonResponse({ ...image, id: '' }),
  new Response('data: [DONE]', {
    headers: { 'content-type': 'text/event-stream' },
  }),
])('rejects malformed image response %#', async (response) => {
  const gateway = createTestGateway();
  jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(imageFetch(gateway, () => response));
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    e2ee: false,
  });
  await expect(
    client.fetch(url, init).then((r) => r.json()),
  ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
});

test('an invalid entry does not reserve a plaintext receipt ID', async () => {
  const gateway = createTestGateway();
  const valid = { url: 'https://example.test/image.png' };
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
        body: JSON.stringify(params),
      })
      .then((r) => r.json());
  await expect(send()).rejects.toMatchObject({
    failure: { code: 'api.invalid_response' },
  });
  malformed = false;
  await expect(send()).resolves.toMatchObject({ id, data: [valid] });
});
