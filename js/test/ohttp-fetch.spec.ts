import {
  AEAD_AES_128_GCM,
  CipherSuite,
  KDF_HKDF_SHA256,
  KEM_DHKEM_X25519_HKDF_SHA256,
} from 'hpke';
import { ChunkedOHTTPServer, KeyConfig, frameChunk } from 'ohttp-ts';
import inputs from '../../test-fixtures/cloud-api-inputs.json';
import cases from '../../test-fixtures/ohttp-transport.json';
import { InferenceClient } from '../src/browser';
import { createOhttpFetch } from '../src/transport/ohttp';
import { ApiError, VerificationError } from '../src/utils/errors';
import {
  createTestGateway,
  inferenceClientOptions,
  keyPair,
  model,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

const BASE_URL = 'https://inference.example/v1/';
const URL = 'https://inference.example/v1/chat/completions?test=1';
let config: Uint8Array;
let server: ChunkedOHTTPServer;

beforeAll(async () => {
  const suite = new CipherSuite(
    KEM_DHKEM_X25519_HKDF_SHA256,
    KDF_HKDF_SHA256,
    AEAD_AES_128_GCM,
  );
  const key = await KeyConfig.generate(suite, 1);
  config = KeyConfig.serialize(key);
  server = new ChunkedOHTTPServer([key]);
});

test('round-trips exact bytes, status and headers while exposing only configured outer auth', async () => {
  const requestBody = new Uint8Array([0, 1, 128, 255]);
  const responseBody = new Uint8Array([255, 0, 128, 7]);
  const abort = new AbortController();
  const transport = jest.fn<ReturnType<typeof fetch>, Parameters<typeof fetch>>(
    async (input, init) => {
      const outer = new Request(input, init);
      expect(outer.url).toBe('https://inference.example/ohttp');
      expect(outer.method).toBe('POST');
      expect(outer.credentials).toBe('include');
      expect(outer.redirect).toBe('error');
      expect(Object.fromEntries(outer.headers)).toEqual({
        authorization: 'Bearer test-token',
        'content-type': 'message/ohttp-chunked-req',
        'x-proxy-token': 'per-call-token',
      });
      const { request, context } = await server.decapsulateRequest(outer);
      expect(request.url).toBe(URL);
      expect(request.method).toBe('POST');
      expect(request.headers.get('x-model-pub-key')).toBe('private-model-key');
      expect(request.headers.get('x-key-mode')).toBe('ephemeral');
      expect(request.headers.get('x-client-pub-key')).toBe(
        'private-client-key',
      );
      expect(new Uint8Array(await request.arrayBuffer())).toEqual(requestBody);
      return context.encapsulateResponse(
        new Response(responseBody, {
          status: 418,
          headers: {
            'x-response': 'preserved',
            'content-type': 'application/octet-stream',
          },
        }),
      );
    },
  );
  const ohttp = createOhttpFetch({
    keyConfig: config,
    baseUrl: BASE_URL,
    fetch: transport,
    forwardedHeaders: [
      'X-Proxy-Token',
      'X-Model-Pub-Key',
      'X-Client-Pub-Key',
      'X-Key-Mode',
      'X-Signing-Algo',
      'X-Encryption-Version',
      'X-Encrypt-All-Fields',
      'Content-Language',
    ],
  });
  const response = await ohttp(URL, {
    method: 'POST',
    headers: {
      authorization: 'Bearer test-token',
      'x-proxy-token': 'per-call-token',
      'x-model-pub-key': 'private-model-key',
      'x-client-pub-key': 'private-client-key',
      'x-key-mode': 'ephemeral',
      'x-signing-algo': 'ecdsa',
      'x-encryption-version': '4',
      'x-encrypt-all-fields': 'true',
      'content-language': 'en',
      'content-type': 'application/octet-stream',
    },
    body: requestBody,
    credentials: 'include',
    signal: abort.signal,
  });
  expect(response.status).toBe(418);
  expect(response.headers.get('x-response')).toBe('preserved');
  expect(response.headers.get('content-type')).toBe('application/octet-stream');
  expect(new Uint8Array(await response.arrayBuffer())).toEqual(responseBody);
});

test('pads short requests of different sizes to the same 16 KiB bucket', async () => {
  const sizes: number[] = [];
  const ohttp = createOhttpFetch({
    keyConfig: config,
    baseUrl: BASE_URL,
    fetch: async (input, init) => {
      const outer = new Request(input, init);
      sizes.push((await outer.clone().arrayBuffer()).byteLength);
      const { request, context } = await server.decapsulateRequest(outer);
      return context.encapsulateResponse(new Response(await request.text()));
    },
  });
  for (const length of [1, 4096]) {
    const body = 'a'.repeat(length);
    const response = await ohttp(URL, { method: 'POST', body });
    expect(await response.text()).toBe(body);
  }
  expect(sizes[0]).toBeGreaterThanOrEqual(16_384);
  expect(sizes[1]).toBe(sizes[0]);
});

test.each([false, true])(
  'rejects the Chat receipt when OHTTP is truncated after [DONE] (E2EE=%s)',
  async (e2ee) => {
    const gateway = createTestGateway();
    const endpoint = await createOhttpEndpoint({
      fetch: gateway.fetch,
      signingKey: keyPair(1),
      truncateResponse: true,
    });
    const transport = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(endpoint.fetch);
    try {
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee,
        ohttp: true,
        signingAlgo: 'ed25519',
      });
      const stream = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
        stream: true,
      });
      const events = stream[Symbol.asyncIterator]();
      const first = await events.next();
      expect(first.value.id).toBe('chatcmpl-stream');
      expect(first.value.choices[0].delta.content).toBe(
        e2ee ? 'hello ' : 'plaintext response',
      );
      if (e2ee)
        expect((await events.next()).value.choices[0].delta.content).toBe(
          'client',
        );
      endpoint.finishResponse();
      const failure = { failure: { code: 'ohttp.decryption_failed' } };
      await expect(events.next()).rejects.toMatchObject(failure);
      await expect(client.verifyResponse(first.value.id)).rejects.toMatchObject(
        failure,
      );
      expect(gateway.state.completionRequests).toBe(1);
      expect(
        endpoint.requests.some((r) => r.url.includes('/v1/signature/')),
      ).toBe(false);
    } finally {
      transport.mockRestore();
    }
  },
);

test.each(['valid', 'truncated', 'tampered'] as const)(
  'streams entity bytes and verifies the final chunk after the BHTTP terminator: %s',
  async (ending) => {
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    let finalFrame!: Uint8Array;
    const ohttp = createOhttpFetch({
      keyConfig: config,
      baseUrl: BASE_URL,
      fetch: async (input, init) => {
        const request = new Request(input, init);
        const requestContext = await server.createRequestContext(
          new Uint8Array(await request.arrayBuffer()),
        );
        const context = await requestContext.createResponseContext();
        // RFC 9292: indeterminate response, status 200, empty headers,
        // one body chunk "hello", content terminator and empty trailers.
        const bhttp = new Uint8Array([
          3, 0x40, 0xc8, 0, 5, 104, 101, 108, 108, 111, 0, 0,
        ]);
        const firstFrame = frameChunk(await context.sealChunk(bhttp), false);
        finalFrame = frameChunk(
          await context.sealFinalChunk(new Uint8Array()),
          true,
        );
        return new Response(
          new ReadableStream<Uint8Array>({
            start(output) {
              controller = output;
              output.enqueue(context.responseNonce);
              output.enqueue(firstFrame);
            },
          }),
          { headers: { 'content-type': 'message/ohttp-chunked-res' } },
        );
      },
    });
    const response = await ohttp(URL);
    if (response.body === null) throw new Error('Expected a streaming body');
    const reader = response.body.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe('hello');
    if (ending !== 'truncated') {
      if (ending === 'tampered') finalFrame[finalFrame.length - 1] ^= 1;
      controller.enqueue(finalFrame);
    }
    controller.close();
    if (ending === 'valid') {
      await expect(reader.read()).resolves.toMatchObject({ done: true });
    } else {
      await expect(reader.read()).rejects.toMatchObject({
        failure: { code: 'ohttp.decryption_failed' },
      });
    }
  },
);

test.each([false, true])(
  'authenticates the final chunk before returning a HEAD response (truncated: %s)',
  async (truncated) => {
    const ohttp = createOhttpFetch({
      keyConfig: config,
      baseUrl: BASE_URL,
      fetch: async (input, init) => {
        const { context } = await server.decapsulateRequest(
          new Request(input, init),
        );
        const response = await context.encapsulateResponse(new Response(null));
        if (!truncated) return response;
        const bytes = await response.arrayBuffer();
        return new Response(bytes.slice(0, -1), response);
      },
    });
    const response = ohttp(URL, { method: 'HEAD' });
    if (truncated) {
      await expect(response).rejects.toMatchObject({
        failure: { code: 'ohttp.decryption_failed' },
      });
    } else {
      await expect(response).resolves.toMatchObject({
        status: 200,
        body: null,
      });
    }
  },
);

test.each([204, 205, 304])(
  'authenticates a bodyless %s response',
  async (status) => {
    const ohttp = createOhttpFetch({
      keyConfig: config,
      baseUrl: BASE_URL,
      fetch: async (input, init) => {
        const { context } = await server.decapsulateRequest(
          new Request(input, init),
        );
        return context.encapsulateResponse(new Response(null, { status }));
      },
    });
    const response = await ohttp(URL);
    expect(response.status).toBe(status);
    expect(response.body).toBeNull();
  },
);

test('preserves abort reasons and cancels a pending encrypted response', async () => {
  const abort = new AbortController();
  let begin!: () => void;
  const started = new Promise<void>((resolve) => {
    begin = resolve;
  });
  const canceled = jest.fn();
  const ohttp = createOhttpFetch({
    keyConfig: config,
    baseUrl: BASE_URL,
    fetch: async (input, init) => {
      const request = new Request(input, init);
      expect(request.signal.aborted).toBe(false);
      begin();
      return new Response(new ReadableStream({ cancel: canceled }), {
        headers: { 'content-type': 'message/ohttp-chunked-res' },
      });
    },
  });
  const pending = ohttp(URL, { signal: abort.signal });
  await started;
  const reason = new Error('caller stopped');
  abort.abort(reason);
  await expect(pending).rejects.toThrow(reason.message);
  expect(canceled).toHaveBeenCalledWith(reason);
});

test.each(['cancel', 'abort'])(
  '%s while reading the decrypted body cancels the outer body',
  async (operation) => {
    const abort = new AbortController();
    const canceled = jest.fn();
    const ohttp = createOhttpFetch({
      keyConfig: config,
      baseUrl: BASE_URL,
      fetch: async (input, init) => {
        const request = new Request(input, init);
        const requestContext = await server.createRequestContext(
          new Uint8Array(await request.arrayBuffer()),
        );
        const context = await requestContext.createResponseContext();
        const firstFrame = frameChunk(
          await context.sealChunk(new Uint8Array([3, 0x40, 0xc8, 0, 1, 65])),
          false,
        );
        return new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(context.responseNonce);
              controller.enqueue(firstFrame);
            },
            cancel: canceled,
          }),
          { headers: { 'content-type': 'message/ohttp-chunked-res' } },
        );
      },
    });
    const response = await ohttp(URL, { signal: abort.signal });
    const reason = new Error('no longer needed');
    if (operation === 'cancel') {
      if (response.body === null) throw new Error('Expected a streaming body');
      await response.body.cancel(reason);
    } else {
      abort.abort(reason);
      await expect(response.arrayBuffer()).rejects.toThrow(reason.message);
    }
    expect(canceled).toHaveBeenCalledWith(reason);
  },
);

test.each(inputs.invalid_base_urls)(
  'rejects invalid OHTTP base URL %s before sending',
  (baseUrl) => {
    const transport = jest.fn<
      ReturnType<typeof fetch>,
      Parameters<typeof fetch>
    >();
    expect(() =>
      createOhttpFetch({ keyConfig: config, baseUrl, fetch: transport }),
    ).toThrow(
      expect.objectContaining({
        failure: expect.objectContaining({
          code: 'api.invalid_input',
          details: expect.objectContaining({
            field: 'baseUrl',
            reason: 'invalid_url',
          }),
        }),
      }),
    );
    expect(transport).not.toHaveBeenCalled();
  },
);

test.each(cases.invalidConfigs)(
  'rejects $name key config before making requests',
  ({ hex }) => {
    const transport = jest.fn<
      ReturnType<typeof fetch>,
      Parameters<typeof fetch>
    >();
    expect(() =>
      createOhttpFetch({
        keyConfig: Buffer.from(hex, 'hex'),
        baseUrl: BASE_URL,
        fetch: transport,
      }),
    ).toThrow(
      expect.objectContaining({
        failure: { code: 'ohttp.key_config_invalid' },
      }),
    );
    expect(transport).not.toHaveBeenCalled();
  },
);

test.each(cases.relayStatuses)(
  'reports OHTTP relay status $status with retryable=$retryable',
  async ({ status, hint, retryable }) => {
    const headers = new Headers();
    if (hint) headers.set('x-should-retry', hint);
    const transport = jest.fn(
      async () => new Response(null, { status, headers }),
    );
    const ohttp = createOhttpFetch({
      keyConfig: config,
      baseUrl: BASE_URL,
      fetch: transport,
    });
    await expect(ohttp(URL)).rejects.toMatchObject({
      failure: {
        code: 'api.http_status',
        details: { resource: 'ohttp', status },
      },
      retryable,
    });
    expect(transport).toHaveBeenCalledTimes(1);
  },
);

test('wraps transport failure and never falls back to plaintext', async () => {
  const cause = new Error('connection failed');
  const transport = jest.fn<ReturnType<typeof fetch>, Parameters<typeof fetch>>(
    async () => {
      throw cause;
    },
  );
  const ohttp = createOhttpFetch({
    keyConfig: config,
    baseUrl: BASE_URL,
    fetch: transport,
  });
  await expect(ohttp(URL)).rejects.toMatchObject({
    failure: {
      code: 'api.transport_failed',
      details: { resource: 'ohttp', reason: 'request' },
    },
    cause,
  });
  expect(transport).toHaveBeenCalledTimes(1);
});

test('rejects an unusable OHTTP key before sending', async () => {
  const transport = jest.fn<
    ReturnType<typeof fetch>,
    Parameters<typeof fetch>
  >();
  const keyConfig = config.slice();
  keyConfig.fill(0, 3, 35);
  const ohttp = createOhttpFetch({
    keyConfig,
    baseUrl: BASE_URL,
    fetch: transport,
  });
  await expect(ohttp(URL)).rejects.toMatchObject({
    failure: { code: 'ohttp.encryption_failed' },
  });
  expect(transport).not.toHaveBeenCalled();
});

test('rejects a different target origin before sending', async () => {
  const transport = jest.fn<
    ReturnType<typeof fetch>,
    Parameters<typeof fetch>
  >();
  const ohttp = createOhttpFetch({
    keyConfig: config,
    baseUrl: BASE_URL,
    fetch: transport,
  });
  await expect(
    ohttp('https://other.example/v1/chat/completions'),
  ).rejects.toMatchObject({
    failure: { code: 'api.invalid_input' },
  });
  expect(transport).not.toHaveBeenCalled();
});

test.each([
  new VerificationError({ code: 'binding.spki_fingerprint_mismatch' }),
  new ApiError({
    code: 'api.http_status',
    details: { resource: 'ohttp', status: 401 },
    retryable: false,
  }),
])('preserves SDK failures from an underlying transport: %s', async (cause) => {
  const ohttp = createOhttpFetch({
    keyConfig: config,
    baseUrl: BASE_URL,
    fetch: async () => {
      throw cause;
    },
  });
  await expect(ohttp(URL)).rejects.toMatchObject({ failure: cause.failure });
});

test('uses global fetch when no transport is supplied', async () => {
  const transport = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (input, init) => {
      const { context } = await server.decapsulateRequest(
        new Request(input, init),
      );
      return context.encapsulateResponse(new Response('default transport'));
    });
  try {
    const ohttp = createOhttpFetch({ keyConfig: config, baseUrl: BASE_URL });
    const response = await ohttp(URL);
    const body = await response.text();
    expect(body).toBe('default transport');
    expect(transport).toHaveBeenCalledTimes(1);
  } finally {
    transport.mockRestore();
  }
});
