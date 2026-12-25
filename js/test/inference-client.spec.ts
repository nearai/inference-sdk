import { Buffer } from 'node:buffer';
import { setImmediate as nextTurn } from 'node:timers/promises';
import nacl from 'tweetnacl';
import streamCases from '../../test-fixtures/stream-receipts.json';
import {
  type AttestationVerificationResult,
  getSdkError,
  InferenceClient,
  openai,
  type SigningIdentity,
  VerificationError,
} from '../src/browser';
import type { InferenceClientBaseOptions } from '../src/inference-client';
import { InferenceClient as NodeInferenceClient } from '../src/node';
import * as nodeHttps from '../src/node/https';
import { createEcdsaGateway, modelPublicKey } from './ecdsa-gateway-fixtures';
import { appCompose, tlsFingerprint } from './fixtures';
import type { TestGateway } from './inference-client-fixtures';
import {
  aggregatorHeader,
  baseUrl,
  chatRequest,
  createSignatureFetch,
  createTestGateway,
  encryptE2eeText,
  eventLog,
  inferenceClientOptions,
  jsonResponse,
  keyHex,
  keyPair,
  mockNodeGatewayAttestation,
  model,
  signedStreamTail,
  streamResponse,
  TestNodeInferenceClient,
  v4ChatStream,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

const secondModel = 'qwen-3.5';

const gatewayApiKey = 'gateway-api-key';

function mockProviderSignatures(gateway: TestGateway): void {
  jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(createSignatureFetch(gateway));
}

function isChatCompletionRequest(input: RequestInfo | URL): boolean {
  const url = input instanceof Request ? input.url : input.toString();
  return new URL(url).pathname === '/v1/chat/completions';
}

describe('inference client', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  test('uses pinned OHTTP for JSON and SSE while retaining evidence, signatures and session reuse', async () => {
    const gateway = createTestGateway({
      streamRecordSeparators: ['\n\r\n', '\r\n\n', '\n\r', '\r\n\r'],
    });
    const endpoint = await createOhttpEndpoint({
      fetch: createSignatureFetch(gateway),
      signingKey: keyPair(1),
    });
    mockNodeGatewayAttestation({
      gateway: { ...gateway, fetch: endpoint.fetch },
    });
    const pinnedFetch = jest.fn(endpoint.fetch);
    const rawFetch = jest.spyOn(globalThis, 'fetch');
    const client = new TestNodeInferenceClient(
      {
        ...inferenceClientOptions(gateway),
        ohttp: true,
        signingAlgo: 'ed25519',
      },
      pinnedFetch,
    );

    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello JSON' }],
    });
    expect(completion.choices[0].message.content).toBe('hello client');
    await expect(client.verifyResponse(completion.id)).resolves.toMatchObject({
      id: completion.id,
      signatureKind: 'provider_tee',
    });
    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello SSE' }],
      stream: true,
    });
    let id = '';
    let content = '';
    for await (const event of stream) {
      id = event.id;
      content += event.choices[0]?.delta.content ?? '';
    }
    expect(content).toBe('hello client');
    await expect(client.verifyResponse(id)).resolves.toMatchObject({
      id,
      signatureKind: 'provider_tee',
    });
    expect(gateway.state.decryptedRequestContent).toEqual([
      'hello JSON',
      'hello SSE',
    ]);
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
    expect(rawFetch).not.toHaveBeenCalled();
    const pinnedPaths = pinnedFetch.mock.calls.map(
      ([request]) => new URL((request as Request).url).pathname,
    );
    expect(pinnedPaths).toEqual([
      `/v1/model/${model}`,
      '/v1/attestation/report',
      '/ohttp',
      `/v1/signature/${completion.id}`,
      '/ohttp',
      `/v1/signature/${id}`,
    ]);
    for (const request of endpoint.requests) {
      expect(request.headers.get(aggregatorHeader.name)).toBe(
        aggregatorHeader.value,
      );
      if (new URL(request.url).pathname === '/ohttp') {
        expect(request.headers.get('content-type')).toBe(
          'message/ohttp-chunked-req',
        );
        expect(request.headers.has('x-model-pub-key')).toBe(false);
      }
    }
  });

  describe.each(['browser', 'Node'] as const)(
    '%s OHTTP preflight',
    (runtime) => {
      test.each(['missing', 'model-signed', 'malformed-config'] as const)(
        'rejects %s Gateway evidence before authenticated requests',
        async (evidence) => {
          const gateway = createTestGateway();
          const endpoint = await createOhttpEndpoint({
            fetch: gateway.fetch,
            signingKey: keyPair(evidence === 'model-signed' ? 2 : 1),
            attestedKeyConfig:
              evidence === 'malformed-config' ? new Uint8Array([0]) : undefined,
          });
          const fetch = evidence === 'missing' ? gateway.fetch : endpoint.fetch;
          jest.spyOn(globalThis, 'fetch').mockImplementation(fetch);
          if (runtime === 'Node') {
            mockNodeGatewayAttestation({ gateway: { ...gateway, fetch } });
          }
          const options: InferenceClientBaseOptions = {
            ...inferenceClientOptions(gateway),
            ohttp: true,
            signingAlgo: 'ed25519',
          };
          const client =
            runtime === 'Node'
              ? new TestNodeInferenceClient(options, fetch)
              : new InferenceClient(options);
          const verification = client.verifyDeployment(model);
          const completion = client.fetch(
            `${baseUrl}chat/completions`,
            chatRequest({ messages: [] }),
          );
          const expectedError = {
            partialResult: { gateway: expect.anything(), models: [] },
            failure: {
              code: {
                missing: 'ohttp.attestation_required',
                'model-signed': 'ohttp.signer_mismatch',
                'malformed-config': 'ohttp.key_config_invalid',
              }[evidence],
            },
          };
          await Promise.all([
            expect(verification).rejects.toMatchObject(expectedError),
            expect(completion).rejects.toMatchObject(expectedError),
          ]);
          expect(gateway.state.gatewayAttestationRequests).toBe(1);
          expect(gateway.state.metadataModels).toEqual([]);
          expect(gateway.state.modelAttestationRequests).toBe(0);
          expect(gateway.state.completionRequests).toBe(0);
          expect(
            endpoint.requests.every(
              (request) => new URL(request.url).pathname !== '/ohttp',
            ),
          ).toBe(true);
        },
      );
    },
  );

  test('calls browser Fetch with the global receiver', async () => {
    const gateway = createTestGateway();
    const providerFetch = createSignatureFetch(gateway);
    jest.spyOn(globalThis, 'fetch').mockImplementation(function (
      this: typeof globalThis | undefined,
      input,
      init,
    ) {
      // Browser Fetch accepts a standalone call, but not an arbitrary receiver.
      if (this !== undefined && this !== globalThis) {
        throw new TypeError('Illegal invocation');
      }
      return providerFetch(input, init);
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    await expect(client.verifyResponse(completion.id)).resolves.toMatchObject({
      id: completion.id,
    });
  });

  test('preflight and receipt reports are independent of the cached session', async () => {
    const gateway = createTestGateway();
    mockProviderSignatures(gateway);
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const { gateway: verifiedGateway, models } =
      await client.verifyDeployment(model);
    const { id } = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    const gatewayNonce = verifiedGateway.report.nonce;
    const modelNonce = models[0].report.nonce;
    const original = models[0].signer.signingAddress;
    verifiedGateway.report.nonce = 'edited preflight';
    const signer: SigningIdentity = models[0].signer;
    signer.signingAddress = 'ff'.repeat(32);
    const receipt = await client.verifyResponse(id);
    if (receipt.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(receipt.attestations[0].signer.signingAddress).toBe(original);
    receipt.attestations[0].report.nonce = 'edited receipt';
    const cached = await client.verifyDeployment(model);
    expect(cached.gateway.report.nonce).toBe(gatewayNonce);
    expect(cached.models[0].report.nonce).toBe(modelNonce);
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);
  });

  test('reuses one inference client for concurrent JSON and streaming responses', async () => {
    const gateway = createTestGateway();
    mockProviderSignatures(gateway);
    const inferenceClient = new InferenceClient(
      inferenceClientOptions(gateway),
    );
    const [completion, stream] = await Promise.all([
      inferenceClient.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'first' }],
      }),
      inferenceClient.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'second' }],
        stream: true,
      }),
    ]);
    expect(completion.choices[0].message.content).toBe('hello client');
    let content = '';
    let streamId = '';
    let streamVerification: Promise<unknown> | undefined;
    for await (const chunk of stream) {
      content += chunk.choices[0]?.delta.content ?? '';
      streamId = chunk.id;
      // The ID is registered before the first chunk reaches the caller.
      streamVerification ??= inferenceClient.verifyResponse(streamId);
    }
    expect(content).toBe('hello client');
    await expect(streamVerification).resolves.toMatchObject({ id: streamId });
    await expect(
      inferenceClient.verifyResponse(completion.id),
    ).resolves.toMatchObject({
      id: completion.id,
      signatureKind: 'provider_tee',
    });
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);
  });

  type ChatResponseBuilder = (request: Request, body: Uint8Array) => Uint8Array;

  function signedChatResponse(
    responseBytes: Uint8Array | ChatResponseBuilder,
    contentType = 'text/event-stream',
    stream?: ReadableStream<Uint8Array>,
  ) {
    const gateway = createTestGateway();
    let signature: Record<string, string>;
    let signatureCalls = 0;
    let sends = 0;
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const path = new URL(request.url).pathname;
      if (path === '/v1/chat/completions') {
        sends++;
        const body = new Uint8Array(await request.arrayBuffer());
        const wire =
          typeof responseBytes === 'function'
            ? responseBytes(request, body)
            : responseBytes;
        signature = gateway.createProviderSignature(body, wire);
        return new Response(stream ?? Buffer.from(wire), {
          headers: { 'content-type': contentType },
        });
      }
      if (path.startsWith('/v1/signature/')) {
        signatureCalls++;
        return jsonResponse(signature);
      }
      return gateway.fetch(request);
    });
    return {
      gateway,
      sends: () => sends,
      signatureCalls: () => signatureCalls,
    };
  }

  const firstChatChunk = 'data: {"id":"chat-1","choices":[]}\n\n';
  const providerErrorFrame =
    'event: error\ndata: {"type":"error","error":{"message":"from-provider"}}\n\n';

  test('cancelling a buffered Chat stream before its terminal event prevents verification', async () => {
    const fixture = signedChatResponse(
      Buffer.from(`${firstChatChunk}${firstChatChunk}data: [DONE]\n\n`),
    );
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const stream = await client.chat.completions.create({
      model,
      messages: [],
      stream: true,
    });
    for await (const event of stream) {
      expect(event.id).toBe('chat-1');
      break;
    }
    await expect(client.verifyResponse('chat-1')).rejects.toBeDefined();
    expect(fixture.signatureCalls()).toBe(0);
  });

  test.each(['before', 'after'])(
    'aborting raw Chat %s the buffered terminal record respects the receipt boundary',
    async (when) => {
      const fixture = signedChatResponse(
        Buffer.from(`${firstChatChunk}${firstChatChunk}data: [DONE]\n\n`),
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const controller = new AbortController();
      const response = await client.fetch(`${baseUrl}chat/completions`, {
        ...chatRequest({ messages: [], stream: true }),
        signal: controller.signal,
      });
      if (!response.body) throw new Error('Expected a Chat stream');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      await nextTurn();
      if (when === 'before') {
        controller.abort();
        await nextTurn();
        const aborted = { name: 'AbortError' };
        await expect(client.verifyResponse('chat-1')).rejects.toMatchObject(
          aborted,
        );
        await expect(reader.read()).rejects.toMatchObject(aborted);
        expect(fixture.signatureCalls()).toBe(0);
        return;
      }
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      expect(decoder.decode((await reader.read()).value)).toBe(
        'data: [DONE]\n\n',
      );
      controller.abort();
      expect((await reader.read()).done).toBe(true);
      await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
        id: 'chat-1',
      });
      expect(fixture.signatureCalls()).toBe(1);
    },
  );

  test('Chat preserves a provider error delivered in the same chunk as the first ID', async () => {
    const fixture = signedChatResponse(
      Buffer.from(firstChatChunk + providerErrorFrame),
    );
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      maxRetries: 1,
    });
    const stream = await client.chat.completions.create({
      model,
      messages: [],
      stream: true,
    });
    const iterator = stream[Symbol.asyncIterator]();
    expect((await iterator.next()).value.id).toBe('chat-1');
    const next = iterator.next();
    await expect(next).rejects.toBeInstanceOf(openai.APIError);
    await expect(next).rejects.toThrow('from-provider');
    await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
    expect(fixture.sends()).toBe(1);
    expect(fixture.signatureCalls()).toBe(0);
  });

  const heartbeat = ': keep-alive\n\n';
  const malformed = 'data: not-json\n\n';
  test.each(
    [false, true].flatMap((e2ee) =>
      [
        {
          name: 'provider error',
          parts: [heartbeat + firstChatChunk + providerErrorFrame],
          provider: true,
        },
        {
          name: 'malformed JSON in one chunk',
          parts: [heartbeat + firstChatChunk + malformed],
          provider: false,
        },
        {
          name: 'malformed JSON in separate chunks',
          parts: [heartbeat, firstChatChunk, malformed],
          provider: false,
        },
      ].map((c) => ({ ...c, e2ee })),
    ),
  )(
    'Chat drains valid records and cancels the source on $name (E2EE=$e2ee)',
    async ({ parts, provider, e2ee }) => {
      const wire = Buffer.from(parts.join(''));
      const cancelled = jest.fn();
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          for (const part of parts) controller.enqueue(Buffer.from(part));
        },
        cancel: cancelled,
      });
      const fixture = signedChatResponse(wire, 'text/event-stream', body);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee,
        e2eeVersion: 3,
        maxRetries: 1,
      });
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [], stream: true }),
      );
      if (!response.body) throw new Error('Expected a Chat stream');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      expect(decoder.decode((await reader.read()).value)).toBe(heartbeat);
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      if (provider)
        expect(decoder.decode((await reader.read()).value)).toBe(
          providerErrorFrame,
        );
      await expect(reader.read()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      expect(cancelled).toHaveBeenCalledTimes(1);
      expect(fixture.sends()).toBe(1);
      expect(fixture.signatureCalls()).toBe(0);
    },
  );
  test.each(
    streamCases.chat.filter(
      ({ name }) => name === 'invalid_json' || name === 'malformed_error',
    ),
  )(
    'Chat stream reports $name after its first ID',
    async ({ ending, error }) => {
      let source!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          source = controller;
        },
      });
      const fixture = signedChatResponse(
        Buffer.from(firstChatChunk + ending),
        'text/event-stream',
        body,
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const stream = await client.chat.completions.create({
        model,
        messages: [],
        stream: true,
      });
      const iterator = stream[Symbol.asyncIterator]();
      source.enqueue(Buffer.from(firstChatChunk));
      expect((await iterator.next()).value.id).toBe('chat-1');
      source.enqueue(Buffer.from(ending));
      await expect(iterator.next()).rejects.toMatchObject({
        failure: { code: error },
      });
      await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
        failure: { code: error },
      });
      expect(fixture.sends()).toBe(1);
      expect(fixture.signatureCalls()).toBe(0);
    },
  );

  test.each(streamCases.chat)(
    'inference retry: Chat stream receipt: $name',
    async ({ ending, error }) => {
      const wire = Buffer.from(firstChatChunk + ending);
      const fixture = signedChatResponse(wire);
      for (const e2ee of [false, true]) {
        const client = new InferenceClient({
          ...inferenceClientOptions(fixture.gateway),
          maxRetries: 1,
          e2ee,
        });
        const response = await client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [], stream: true }),
        );
        if (error === null) {
          expect(await response.text()).not.toContain('data: not-json');
          await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
            id: 'chat-1',
          });
        } else {
          await expect(response.arrayBuffer()).rejects.toMatchObject({
            failure: { code: error },
          });
          await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
            failure: { code: error },
          });
        }
        await expect(client.verifyResponse('other')).rejects.toMatchObject({
          failure: { code: 'api.completion_not_found' },
        });
        client.clearResponseCache();
      }
      expect(fixture.signatureCalls()).toBe(error === null ? 2 : 0);
      expect(fixture.sends()).toBe(2);
    },
  );

  test.each(streamCases.chat_v4)(
    'v4 stream after authenticated ID: $name',
    async ({ name, event, error }) => {
      const fixture = signedChatResponse((request, body) =>
        v4ChatStream(request, body, event),
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2eeVersion: 4,
        maxRetries: 1,
      });
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [], stream: true }),
      );
      if (!response.body) throw new Error('Expected a Chat stream');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      if (error === null || name === 'provider_error') {
        expect(decoder.decode((await reader.read()).value)).toBe(
          `data: ${JSON.stringify(event)}\n\n`,
        );
      }
      if (error === null) {
        expect(decoder.decode((await reader.read()).value)).toBe(
          'data: [DONE]\n\n',
        );
        expect((await reader.read()).done).toBe(true);
        await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
          id: 'chat-1',
        });
      } else {
        const failure = { failure: { code: error } };
        await expect(reader.read()).rejects.toMatchObject(failure);
        await expect(client.verifyResponse('chat-1')).rejects.toMatchObject(
          failure,
        );
      }
      await expect(client.verifyResponse('other')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.sends()).toBe(1);
      expect(fixture.signatureCalls()).toBe(error === null ? 1 : 0);
    },
  );

  test('rejects the Chat receipt when the signed stream fails decryption', async () => {
    const wire = Buffer.from(
      'data: {"id":"chat-1","choices":[]}\n\ndata: {"id":"chat-1","choices":[{"delta":{"content":"invalid"}}]}\n\ndata: [DONE]\n\n',
    );
    const fixture = signedChatResponse(wire);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: true,
      maxRetries: 2,
    });
    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [], stream: true }),
    );
    await expect(response.arrayBuffer()).rejects.toMatchObject({
      failure: { code: 'e2ee.decryption_failed' },
    });
    await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
      failure: { code: 'e2ee.decryption_failed' },
    });
    expect(fixture.sends()).toBe(1);
    expect(fixture.signatureCalls()).toBe(0);
  });

  test.each([false, true])(
    'Chat delivers [DONE] after capturing the signed tail (E2EE=%s)',
    async (e2ee) => {
      const prefix = Buffer.from(
        'data: {"id":"chat-1","choices":[]}\n\ndata: [DONE]\n\n',
      );
      let source!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          source = controller;
          source.enqueue(prefix);
        },
      });
      const fixture = signedChatResponse(
        Buffer.concat([prefix, signedStreamTail]),
        'text/event-stream',
        body,
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee,
      });
      const stream = await client.chat.completions.create({
        model,
        messages: [],
        stream: true,
      });
      const events = stream[Symbol.asyncIterator]();
      expect((await events.next()).value?.id).toBe('chat-1');
      const finished = events.next();
      try {
        const nextTurn = new Promise((resolve) =>
          setImmediate(resolve, 'waiting'),
        );
        expect(await Promise.race([finished, nextTurn])).toBe('waiting');
      } finally {
        source.enqueue(signedStreamTail);
        source.close();
      }
      expect((await finished).done).toBe(true);
      await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
        id: 'chat-1',
      });
      expect(fixture.signatureCalls()).toBe(1);
    },
  );

  test.each(['chat/completions', 'responses'])(
    'rejects %s [DONE] without an ID before exposing it',
    async (endpoint) => {
      const gateway = createTestGateway();
      const payload =
        endpoint === 'responses'
          ? { response: { id: 'late-id' } }
          : { id: 'late-id' };
      const records = [
        'data: [DONE]\n\n',
        `data: ${JSON.stringify(payload)}\n\n`,
      ];
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        return new URL(request.url).pathname === `/v1/${endpoint}`
          ? Promise.resolve(streamResponse(records))
          : gateway.fetch(request);
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}${endpoint}`,
        chatRequest({ messages: [], input: 'Hello', stream: true }),
      );
      await expect(response.body?.getReader().read()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      await expect(client.verifyResponse('late-id')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
    },
  );

  test.each([
    ['default', undefined, 60 * 60 * 1000],
    ['custom', 1000, 1000],
    ['long', 2 ** 31, 2 ** 31],
  ] as const)(
    'expires response records at the %s TTL independently of the attestation cache',
    async (_label, responseCacheTimeToLiveMs, expectedTtl) => {
      const gateway = createTestGateway();
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        responseCacheTimeToLiveMs,
      });
      jest.useFakeTimers({
        doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'],
      });
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });
      jest.advanceTimersByTime(expectedTtl - 1);
      await client.verifyResponse(completion.id);
      await expect(client.verifyResponse(completion.id)).resolves.toMatchObject(
        {
          id: completion.id,
        },
      );
      jest.advanceTimersByTime(1);
      await expect(client.verifyResponse(completion.id)).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
    },
  );

  test.each([
    [false, false],
    [true, true],
  ])(
    'shares one signature lookup and isolates verified reports (TEE=%s, stream=%s)',
    async (tee, streaming) => {
      const gateway = createTestGateway({
        providerType: tee ? 'vllm' : 'openai',
        attestationSupported: tee,
      });
      const fetch = createSignatureFetch(
        gateway,
        tee ? 'provider_tee' : 'gateway',
      );
      let signatureRequests = 0;
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        if (new URL(request.url).pathname.startsWith('/v1/signature/')) {
          signatureRequests++;
        }
        return fetch(request);
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: tee,
      });
      const request = {
        model,
        messages: [{ role: 'user' as const, content: 'hello' }],
      };
      let id = '';
      if (streaming) {
        const stream = await client.chat.completions.create({
          ...request,
          stream: true,
        });
        for await (const chunk of stream) id = chunk.id;
      } else {
        id = (await client.chat.completions.create(request)).id;
      }
      const [first, concurrent] = await Promise.all([
        client.verifyResponse(id),
        client.verifyResponse(id),
      ]);
      expect(first.id).toBe(id);
      expect(concurrent).toEqual(first);
      const evidence =
        first.signatureKind === 'gateway'
          ? first.attestation
          : first.attestations[0];
      evidence.report.nonce = 'edited';
      expect(concurrent).not.toEqual(first);
      expect(await client.verifyResponse(id)).toEqual(concurrent);
      expect(signatureRequests).toBe(1);
    },
  );

  test.each([false, true])(
    'clears receipts while preserving the session (TEE=%s)',
    async (tee) => {
      const gateway = createTestGateway({
        providerType: tee ? 'vllm' : 'openai',
        attestationSupported: tee,
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(
          createSignatureFetch(gateway, tee ? 'provider_tee' : 'gateway'),
        );
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: tee,
      });
      const request = {
        model,
        messages: [{ role: 'user' as const, content: 'hello' }],
      };
      const first = await client.chat.completions.create(request);
      await client.verifyResponse(first.id);

      client.clearResponseCache();
      await expect(client.verifyResponse(first.id)).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });

      const next = await client.chat.completions.create(request);
      await expect(client.verifyResponse(next.id)).resolves.toMatchObject({
        id: next.id,
      });
      expect(gateway.state.gatewayAttestationRequests).toBe(1);
      expect(gateway.state.modelAttestationRequests).toBe(tee ? 1 : 0);
    },
  );

  test.each([0, 1])(
    'clearing receipts immediately after create excludes that request (maxRetries: %i)',
    async (maxRetries) => {
      const gateway = createTestGateway();
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        maxRetries,
      });
      const pending = client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });
      client.clearResponseCache();
      const { id } = await pending;
      await expect(client.verifyResponse(id)).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(gateway.state.completionRequests).toBe(1);
    },
  );

  test('does not retain a response that arrives after the cache was cleared', async () => {
    const gateway = createTestGateway();
    const fetch = createSignatureFetch(gateway);
    let resumeResponse!: () => void;
    let responseReady!: () => void;
    const resume = new Promise<void>((resolve) => {
      resumeResponse = resolve;
    });
    const ready = new Promise<void>((resolve) => {
      responseReady = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const response = await fetch(input, init);
      if (isChatCompletionRequest(input)) {
        responseReady();
        await resume;
      }
      return response;
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const completion = client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    await ready;
    client.clearResponseCache();
    resumeResponse();
    const result = await completion;
    expect(result.choices[0].message.content).toBe('hello client');
    await expect(client.verifyResponse(result.id)).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
  });

  test.each([
    'attestationCacheTimeToLiveMs',
    'responseCacheTimeToLiveMs',
  ] as const)(
    'rejects invalid durations for %s before network access',
    (field) => {
      const network = jest.spyOn(globalThis, 'fetch');
      for (const value of [
        -1,
        Number.NaN,
        Number.POSITIVE_INFINITY,
        Number.NEGATIVE_INFINITY,
      ]) {
        expect(
          () => new InferenceClient({ apiKey: gatewayApiKey, [field]: value }),
        ).toThrow(
          expect.objectContaining({
            failure: expect.objectContaining({
              code: 'api.invalid_input',
              details: expect.objectContaining({ field }),
            }),
          }),
        );
      }
      expect(network).not.toHaveBeenCalled();
    },
  );

  test.each([404, 503])(
    'retries response verification after HTTP %i',
    async (status) => {
      const gateway = createTestGateway();
      const providerFetch = createSignatureFetch(gateway);
      let signatureRequests = 0;
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        if (new URL(request.url).pathname.startsWith('/v1/signature/')) {
          signatureRequests += 1;
          if (signatureRequests === 1) {
            return Promise.resolve(new Response('try again', { status }));
          }
        }
        return providerFetch(request);
      });
      const client = new InferenceClient(inferenceClientOptions(gateway));
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });

      await expect(client.verifyResponse(completion.id)).rejects.toMatchObject({
        failure: { code: 'api.http_status', details: { status } },
        retryable: true,
      });
      await expect(client.verifyResponse(completion.id)).resolves.toMatchObject(
        {
          id: completion.id,
        },
      );
      expect(signatureRequests).toBe(2);
      expect(gateway.state.completionRequests).toBe(1);
    },
  );

  test('preserves proxy authorization', async () => {
    const authorization = 'Bearer proxy-token';
    const gateway = createTestGateway({
      expectedRequestHeader: { name: 'authorization', value: authorization },
    });
    mockProviderSignatures(gateway);
    const inferenceClient = new InferenceClient({
      ...inferenceClientOptions(gateway),
      headers: { Authorization: authorization },
    });

    const completion = await inferenceClient.chat.completions.create(
      {
        model,
        messages: [{ role: 'user', content: 'hello' }],
      },
      { headers: { Authorization: 'Bearer unused-placeholder' } },
    );
    await expect(
      inferenceClient.verifyResponse(completion.id),
    ).resolves.toMatchObject({
      id: completion.id,
    });
  });

  test.each([true, false])(
    'uses header-only authentication and e2ee=%s',
    async (e2ee) => {
      const gateway = createTestGateway({
        expectedRequestHeader: { name: 'x-api-key', value: 'proxy-key' },
      });
      const providerFetch = createSignatureFetch(gateway);
      const requests: Request[] = [];
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        requests.push(request);
        return providerFetch(request);
      });
      const inferenceClient = new InferenceClient({
        ...inferenceClientOptions(gateway),
        headers: { 'X-API-Key': 'proxy-key' },
        e2ee,
      });

      const completion = await inferenceClient.chat.completions.create(
        {
          model,
          messages: [{ role: 'user', content: 'hello' }],
        },
        { headers: { Authorization: 'Bearer unused-placeholder' } },
      );
      const verified = await inferenceClient.verifyResponse(completion.id);

      expect(verified.id).toBe(completion.id);

      for (const request of requests) {
        expect(request.headers.has('authorization')).toBe(false);
      }
    },
  );

  test.each([undefined, gatewayApiKey])(
    'supports optional Gateway API key %s',
    async (apiKey) => {
      const gateway = createTestGateway({
        expectedRequestHeader: {
          name: 'authorization',
          value: apiKey === undefined ? null : `Bearer ${apiKey}`,
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const client = new InferenceClient({
        apiKey,
        baseUrl,
        gatewayVerification: {
          verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
        },
        modelVerification: {
          verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
        },
      });

      const request = chatRequest({
        messages: [{ role: 'user', content: 'hello model' }],
      });
      const headers = new Headers(request.headers);
      headers.set('Api-Key', 'fallback');
      headers.set('X-API-Key', 'proxy');
      await client.fetch(`${baseUrl}chat/completions`, { ...request, headers });

      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: 1,
        completionRequests: 1,
      });
      const sent = gateway.state.completionRequestsSeen[0].headers;
      expect(sent.get('api-key')).toBe(
        apiKey === undefined ? 'fallback' : null,
      );
      expect(sent.get('x-api-key')).toBe('proxy');
      expect(gateway.state.gatewayAttestationIncludeSpkiFingerprints).toEqual([
        false,
      ]);
    },
  );

  test.each([true, false])(
    'preverifies without Chat and reuses evidence for 60 minutes (TEE: %s)',
    async (attestationSupported) => {
      const gateway = createTestGateway({ attestationSupported });
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const now = jest.spyOn(Date, 'now').mockReturnValue(0);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: attestationSupported,
      });

      const result: AttestationVerificationResult =
        await client.verifyDeployment(model);
      expect(result).toMatchObject({
        verifiedAt: 0,
        gateway: { tcbStatus: 'UpToDate', tlsBinding: { kind: 'none' } },
      });
      expect(result.models).toHaveLength(attestationSupported ? 1 : 0);
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: attestationSupported ? 1 : 0,
        completionRequests: 0,
      });
      now.mockReturnValue(42);
      const cached = await client.verifyDeployment(model);
      expect(cached).toEqual(result);
      now.mockReturnValue(60 * 60 * 1000 - 1);
      await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
      });
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        metadataModels: [model],
        modelAttestationRequests: attestationSupported ? 1 : 0,
        completionRequests: 1,
      });
      now.mockReturnValue(60 * 60 * 1000);
      await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          messages: [{ role: 'user', content: 'refresh evidence' }],
        }),
      );
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 2,
        metadataModels: [model, model],
        modelAttestationRequests: attestationSupported ? 2 : 0,
        completionRequests: 2,
      });
      const refreshed = await client.verifyDeployment(model);
      expect(refreshed.verifiedAt).toBe(60 * 60 * 1000);
      expect(refreshed.gateway.report.nonce).not.toBe(
        result.gateway.report.nonce,
      );
      expect(gateway.state.gatewayAttestationRequests).toBe(2);
    },
  );

  test('shares a forced refresh while ordinary callers keep the cached session', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const original = await client.verifyDeployment(model);
    const other = await client.verifyDeployment(secondModel);

    const [fresh, cached, joined] = await Promise.all([
      client.verifyDeployment(model, { forceRefresh: true }),
      client.verifyDeployment(model),
      client.verifyDeployment(model, { forceRefresh: true }),
    ]);

    expect(cached).toEqual(original);
    expect(fresh.gateway.report.nonce).not.toBe(original.gateway.report.nonce);
    expect(joined).toEqual(fresh);
    expect(await client.verifyDeployment(model)).toEqual(fresh);
    expect(await client.verifyDeployment(secondModel)).toEqual(other);
    expect(gateway.state.modelAttestationModels).toEqual([
      model,
      secondModel,
      model,
    ]);
  });

  test('keeps the cached session after a failed refresh and permits retry', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const tdxQuote = jest.fn(gateway.tdxQuoteVerifier);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      gatewayVerification: { verifiers: { cpu: { intel: tdxQuote } } },
    });
    const original = await client.verifyDeployment(model);
    tdxQuote.mockImplementationOnce(() => {
      throw new Error('quote rejected');
    });

    await expect(
      client.verifyDeployment(model, { forceRefresh: true }),
    ).rejects.toMatchObject({
      failure: { code: 'quote.verification_failed' },
    });
    expect(await client.verifyDeployment(model)).toEqual(original);
    const fresh = await client.verifyDeployment(model, { forceRefresh: true });
    expect(fresh.gateway.report.nonce).not.toBe(original.gateway.report.nonce);
    expect(gateway.state.gatewayAttestationRequests).toBe(3);
  });

  test('verifies every request when the attestation cache time-to-live is zero', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      attestationCacheTimeToLiveMs: 0,
    });

    await client.verifyDeployment(model);
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello again' }] }),
    );

    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 3,
      modelAttestationRequests: 3,
      completionRequests: 2,
    });
  });

  test('refreshes verified evidence after its cache time-to-live expires', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const now = jest.spyOn(Date, 'now').mockReturnValue(0);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      attestationCacheTimeToLiveMs: 100,
    });

    await client.verifyDeployment(model);
    now.mockReturnValue(100);
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello again' }] }),
    );

    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 2,
      modelAttestationRequests: 2,
      completionRequests: 1,
    });
  });

  test('verifies the requested model and passes it to the deployment policy', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const policyModels: string[] = [];
    const options = inferenceClientOptions(gateway);
    const client = new InferenceClient({
      ...options,
      modelVerification: {
        ...options.modelVerification,
        policy: {
          deployment({ model }) {
            policyModels.push(model);
          },
        },
      },
    });

    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'first model' }] }),
    );
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        model: secondModel,
        messages: [{ role: 'user', content: 'second model' }],
      }),
    );

    expect(gateway.state.modelAttestationModels).toEqual([model, secondModel]);
    expect(policyModels).toEqual([model, secondModel]);
  });

  test('checks Gateway deployment before contacting the model endpoint', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const cause = new Error('Gateway rejected');
    const deployment = jest.fn(async () => {
      await Promise.resolve();
      throw cause;
    });
    const options = inferenceClientOptions(gateway);
    const client = new InferenceClient({
      ...options,
      gatewayVerification: {
        ...options.gatewayVerification,
        policy: { deployment },
      },
    });

    await expect(client.verifyDeployment(model)).rejects.toMatchObject({
      failure: { code: 'policy.deployment_rejected' },
      cause,
    });
    expect(deployment).toHaveBeenCalledWith({
      appCompose,
      runtimeMeasurements: expect.any(Object),
    });
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      metadataModels: [],
      modelAttestationRequests: 0,
    });
  });

  test('skips the model deployment policy when GPU evidence is required but missing', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const options = inferenceClientOptions(gateway);
    const deployment = jest.fn();
    const client = new InferenceClient({
      ...options,
      modelVerification: {
        ...options.modelVerification,
        policy: { gpuEvidence: 'required', deployment },
      },
    });
    await expect(client.verifyDeployment(model)).rejects.toMatchObject({
      failure: { code: 'policy.gpu_evidence_required' },
    });
    expect(deployment).not.toHaveBeenCalled();
  });

  test('caches verified sessions by exact model', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await client.verifyDeployment(model);
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        model: secondModel,
        messages: [{ role: 'user', content: 'second model' }],
      }),
    );
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'first model again' }],
      }),
    );

    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 2,
      modelAttestationRequests: 2,
      completionRequests: 2,
    });
    expect(gateway.state.modelAttestationModels).toEqual([model, secondModel]);
  });

  test('keeps concurrent verification separate for different models', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await Promise.all([
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'first model' }] }),
      ),
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          model: secondModel,
          messages: [{ role: 'user', content: 'second model' }],
        }),
      ),
    ]);

    expect(gateway.state.modelAttestationModels).toEqual(
      expect.arrayContaining([model, secondModel]),
    );
    expect(gateway.state.modelAttestationRequests).toBe(2);
  });

  test('shares concurrent verification between verifyDeployment and Chat for the same model', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const [first, second] = await Promise.all([
      client.verifyDeployment(model),
      client.verifyDeployment(model),
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'first request' }] }),
      ),
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          messages: [{ role: 'user', content: 'second request' }],
        }),
      ),
    ]);

    expect(second).toEqual(first);
    expect(first.models).toHaveLength(1);
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 2,
    });
  });

  test.each(['gatewayVerification', 'modelVerification'] as const)(
    'does not cache rejected preverification from %s',
    async (verificationOptions) => {
      const gateway = createTestGateway();
      mockProviderSignatures(gateway);
      const tdxQuote = jest
        .fn(gateway.tdxQuoteVerifier)
        .mockImplementationOnce(() => {
          throw new Error('quote rejected');
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        [verificationOptions]: { verifiers: { cpu: { intel: tdxQuote } } },
      });

      await expect(client.verifyDeployment(model)).rejects.toMatchObject({
        failure: { code: 'quote.verification_failed' },
      });
      expect(gateway.state.completionRequests).toBe(0);

      await client.verifyDeployment(model);
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
      });
      const verified = await client.verifyResponse(completion.id);
      expect(verified.signatureKind).toBe('provider_tee');
      expect(tdxQuote).toHaveBeenCalledTimes(2);
      expect(gateway.state.gatewayAttestationRequests).toBe(2);
      expect(gateway.state.completionRequests).toBe(1);
    },
  );

  test('aborts one caller without cancelling shared attestation verification', async () => {
    const gateway = createTestGateway();
    let gatewayAttestationRequest: Request | undefined;
    let resolveGatewayAttestation: (response: Response) => void = () => {};
    const gatewayAttestationResponse = new Promise<Response>((resolve) => {
      resolveGatewayAttestation = resolve;
    });
    let notifyGatewayAttestationStarted: () => void = () => {};
    const gatewayAttestationStarted = new Promise<void>((resolve) => {
      notifyGatewayAttestationStarted = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (
        url.pathname === '/v1/attestation/report' &&
        !url.searchParams.has('model')
      ) {
        gatewayAttestationRequest = request;
        notifyGatewayAttestationStarted();
        return gatewayAttestationResponse;
      }
      return gateway.fetch(request);
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const controller = new AbortController();

    const aborted = client.fetch(`${baseUrl}chat/completions`, {
      ...chatRequest({ messages: [{ role: 'user', content: 'cancel me' }] }),
      signal: controller.signal,
    });
    await gatewayAttestationStarted;

    const succeeding = client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'still send me' }] }),
    );
    controller.abort();

    await expect(aborted).rejects.toMatchObject({ name: 'AbortError' });
    if (gatewayAttestationRequest === undefined) {
      throw new Error('Expected a Gateway attestation request');
    }
    resolveGatewayAttestation(await gateway.fetch(gatewayAttestationRequest));

    expect((await succeeding).status).toBe(200);
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 1,
    });
  });

  test('requires a model before it fetches attestation evidence', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await expect(
      client.fetch(`${baseUrl}chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          messages: [{ role: 'user', content: 'hello model' }],
        }),
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: 'request body' },
      },
    });
    expect(gateway.state.gatewayAttestationRequests).toBe(0);
    expect(gateway.state.modelAttestationRequests).toBe(0);
  });

  test('blocks an E2EE request when model evidence has no signing public key', async () => {
    const gateway = createTestGateway({ includeModelPublicKey: false });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await expect(
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      ),
    ).rejects.toMatchObject({
      failure: { code: 'e2ee.model_public_key_required' },
    });
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 0,
    });
  });

  test('rejects an empty encrypted Chat response', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) =>
      isChatCompletionRequest(input)
        ? new Response(null, {
            status: 204,
            headers: { 'content-type': 'application/json' },
          })
        : gateway.fetch(input, init),
    );
    const client = new InferenceClient(inferenceClientOptions(gateway));
    await expect(
      client.fetch(
        new URL('chat/completions', baseUrl),
        chatRequest({ messages: [{ role: 'user', content: 'hello' }] }),
      ),
    ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
  });

  test('fetch encrypts Chat, removes the original length and decrypts the response', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const request = new Request(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'hello model' }],
      }),
    );
    request.headers.set('content-length', '1');

    const response = await client.fetch(request);

    await expect(response.json()).resolves.toMatchObject({
      choices: [{ message: { content: 'hello client' } }],
    });
    expect(gateway.state.decryptedRequestContent).toEqual(['hello model']);
    const { headers } = gateway.state.completionRequestsSeen[0];
    expect(headers.get('x-model-pub-key')).toBe(keyHex(keyPair(2).publicKey));
    expect(headers.has('content-length')).toBe(false);
  });

  test('skips a report without a public key and retains the selected nonadjacent signer group', async () => {
    const gateway = createTestGateway({ includeSecondModelAttestation: true });
    const fetch = createSignatureFetch(gateway);
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const response = await fetch(request);
      const url = new URL(request.url);
      if (
        url.pathname === '/v1/attestation/report' &&
        url.searchParams.has('model')
      ) {
        const body = await response.json();
        body.model_attestations.push(body.model_attestations[0]);
        body.model_attestations.unshift({
          ...body.model_attestations[1],
          signing_public_key: null,
        });
        return jsonResponse(body);
      }
      return response;
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const result = await client.verifyDeployment(model);
    expect(result.models.map(({ signer }) => signer.signingAddress)).toEqual([
      keyHex(keyPair(3).publicKey),
      keyHex(keyPair(2).publicKey),
      keyHex(keyPair(3).publicKey),
      keyHex(keyPair(2).publicKey),
    ]);
    for (const attestation of [result.gateway, ...result.models]) {
      expect(attestation.report).toMatchObject({
        signer: attestation.signer,
        intelQuote: `${attestation.signer.signingAddress}:${attestation.report.nonce}`,
        eventLog,
        appCompose: attestation.deployment.appCompose,
      });
    }

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [{ message: { content: 'hello client' } }],
    });
    expect(gateway.state.decryptedRequestContent).toEqual(['hello model']);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    const receipt = await client.verifyResponse('chatcmpl-test');
    if (receipt.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(result.models[0].signingPublicKey).toBeUndefined();
    expect(receipt.attestations).toEqual([result.models[1], result.models[3]]);
  });

  test.each([
    { e2ee: false, stream: false },
    { e2ee: true, stream: true },
  ])(
    'retains shared-signer reports for Chat (e2ee=$e2ee, stream=$stream)',
    async ({ e2ee, stream }) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      mockProviderSignatures(gateway);
      const deployment = jest.fn();
      const options = inferenceClientOptions(gateway);
      const client = new InferenceClient({
        ...options,
        e2ee,
        modelVerification: {
          ...options.modelVerification,
          policy: { deployment },
        },
      });
      const preflight = await client.verifyDeployment(model);
      expect(preflight.models).toHaveLength(2);
      expect(preflight.models[0].report.intelQuote).not.toBe(
        preflight.models[1].report.intelQuote,
      );
      expect(deployment).toHaveBeenCalledTimes(2);

      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          stream,
          messages: [{ role: 'user', content: 'hello model' }],
        }),
      );
      await response.text();
      const verified = await client.verifyResponse(
        stream
          ? 'chatcmpl-stream'
          : e2ee
            ? 'chatcmpl-test'
            : 'chatcmpl-plaintext',
      );
      expect(verified.signatureKind).toBe('provider_tee');
      if (verified.signatureKind !== 'provider_tee')
        throw new Error('Expected model receipt');
      expect(verified.attestations).toEqual(preflight.models);
      expect(deployment).toHaveBeenCalledTimes(2);

      expect(gateway.state.modelAttestationRequests).toBe(1);
    },
  );

  test.each([false, true])(
    'keeps Gateway receipts separate from model reports (stream=%s)',
    async (stream) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(createSignatureFetch(gateway, 'gateway'));
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });
      const preflight = await client.verifyDeployment(model);
      expect(preflight.models).toHaveLength(2);
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ stream, messages: [{ role: 'user', content: 'hello' }] }),
      );
      await response.text();
      const receipt = await client.verifyResponse(
        stream ? 'chatcmpl-stream' : 'chatcmpl-plaintext',
      );
      if (receipt.signatureKind !== 'gateway')
        throw new Error('Expected Gateway receipt');
      expect(receipt.attestation).toEqual(preflight.gateway);
      expect(receipt).not.toHaveProperty('attestations');
    },
  );

  test('stops before verifying the next model when the first report fails', async () => {
    const gateway = createTestGateway({
      includeSecondModelAttestation: true,
      sharedModelSigner: true,
    });
    mockProviderSignatures(gateway);
    const first = new Error('first report');
    const intel = jest.fn((_quote: string) => {
      throw first;
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      modelVerification: { verifiers: { cpu: { intel } } },
    });
    await expect(client.verifyDeployment(model)).rejects.toMatchObject({
      failure: { code: 'quote.verification_failed' },
      cause: first,
      partialResult: { models: [] },
    });
    expect(intel).toHaveBeenCalledTimes(1);
    expect(intel.mock.calls[0][0]).not.toMatch(/:replica-2$/);
  });

  test.each([
    ['quote', 'quote.verification_failed'],
    ['debug', 'policy.debug_enabled'],
    ['policy', 'policy.deployment_rejected'],
  ] as const)(
    'retains only the first report when the second shared-signer %s fails before Chat',
    async (failure, code) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      mockProviderSignatures(gateway);
      const deployment = jest
        .fn()
        .mockResolvedValueOnce(undefined)
        .mockRejectedValueOnce(new Error('second deployment rejected'));
      const intel = jest.fn((quote: string) => {
        if (failure === 'quote' && quote.endsWith(':replica-2'))
          throw new Error('second quote rejected');
        const result = gateway.tdxQuoteVerifier(quote);
        return failure === 'debug' && quote.endsWith(':replica-2')
          ? { ...result, debugEnabled: true }
          : result;
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        modelVerification: {
          verifiers: { cpu: { intel } },
          policy: { deployment },
        },
      });
      const error = await client.chat.completions
        .create({ model, messages: [{ role: 'user', content: 'hello model' }] })
        .catch(getSdkError);
      expect(error).toMatchObject({
        failure: { code },
        partialResult: {
          gateway: { signer: { signingAddress: keyHex(keyPair(1).publicKey) } },
          models: [{ report: { intelQuote: intel.mock.calls[0][0] } }],
        },
      });
      expect(JSON.stringify(error)).not.toContain('intelQuote');
      expect(intel).toHaveBeenCalledTimes(2);
      expect(deployment).toHaveBeenCalledTimes(failure === 'policy' ? 2 : 1);
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        metadataModels: [model],
        modelAttestationRequests: 1,
        completionRequests: 0,
      });
    },
  );

  test('keeps the request signer group after a later attestation refresh', async () => {
    const gateway = createTestGateway({
      includeSecondModelAttestation: true,
      sharedModelSigner: true,
    });
    mockProviderSignatures(gateway);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      attestationCacheTimeToLiveMs: 0,
    });
    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello model' }],
    });
    const refreshed = await client.verifyDeployment(model);
    const receipt = await client.verifyResponse(completion.id);
    if (receipt.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(receipt.attestations).toHaveLength(2);
    expect(receipt.attestations[0].report.nonce).not.toBe(
      refreshed.models[0].report.nonce,
    );
    expect(receipt.attestations[0].report.nonce).toBe(
      receipt.attestations[1].report.nonce,
    );
    expect(gateway.state.modelAttestationRequests).toBe(2);
  });

  test.each([false, true])(
    'rejects a provider signature from a different verified model candidate (e2ee=%s)',
    async (e2ee) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
      });
      const signWithSelectedKey = gateway.createProviderSignature;
      const otherKey = keyPair(3);
      jest
        .spyOn(gateway, 'createProviderSignature')
        .mockImplementation((requestBody, responseBody) => {
          const signature = signWithSelectedKey(requestBody, responseBody);
          return {
            ...signature,
            signing_address: keyHex(otherKey.publicKey),
            signature: keyHex(
              nacl.sign.detached(
                Buffer.from(signature.text),
                otherKey.secretKey,
              ),
            ),
          };
        });
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee,
      });
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });

      expect(
        gateway.state.completionRequestsSeen[0].headers.get('x-model-pub-key'),
      ).toBe(keyHex(keyPair(2).publicKey));
      await expect(client.verifyResponse(completion.id)).rejects.toMatchObject({
        failure: { code: 'signature.signer_mismatch' },
      });
    },
  );

  async function pauseAfterFirstEvent(separator: string) {
    const gateway = createTestGateway({ streamRecordSeparators: [separator] });
    const providerFetch = createSignatureFetch(gateway);
    let resume!: () => void;
    const ready = new Promise<void>((resolve) => {
      resume = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const response = await providerFetch(input, init);
      if (!isChatCompletionRequest(input)) return response;
      let chunks = 0;
      return new Response(
        response.body?.pipeThrough(
          new TransformStream<Uint8Array, Uint8Array>({
            async transform(chunk, controller) {
              // The fixture splits its first event into two transport chunks.
              if (chunks++ === 2) await ready;
              controller.enqueue(chunk);
            },
          }),
        ),
        { headers: response.headers },
      );
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
      stream: true,
    });
    const iterator = stream[Symbol.asyncIterator]();
    const first = await iterator.next();
    expect(first.value?.choices[0]?.delta.content).toBe('hello ');
    async function finish() {
      resume();
      expect((await iterator.next()).value?.choices[0]?.delta.content).toBe(
        'client',
      );
      expect((await iterator.next()).done).toBe(true);
    }
    return { client, finish };
  }

  test.each(['\n\n', '\r\n\r\n'])(
    'registers the first SSE event ending in %j before the next event arrives',
    async (separator) => {
      const { client, finish } = await pauseAfterFirstEvent(separator);
      const verification = expect(
        client.verifyResponse('chatcmpl-stream'),
      ).resolves.toMatchObject({
        id: 'chatcmpl-stream',
        signatureKind: 'provider_tee',
      });
      await finish();
      await verification;
    },
  );

  test('finishing a stream does not restore a cleared receipt', async () => {
    const { client, finish } = await pauseAfterFirstEvent('\n\n');
    client.clearResponseCache();
    await finish();
    await expect(
      client.verifyResponse('chatcmpl-stream'),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
  });

  test('supports a non-streaming OpenAI-compatible chat call', async () => {
    const gateway = createTestGateway({
      expectedRequestHeader: {
        name: 'authorization',
        value: 'Bearer browser-token',
      },
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      headers: { authorization: 'Bearer browser-token' },
    });

    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello model' }],
    });

    expect(completion.choices[0]?.message.content).toBe('hello client');
    expect(gateway.state.decryptedRequestContent).toEqual(['hello model']);
  });

  test('delivers decrypted function calls through the OpenAI Chat stream', async () => {
    const fixture = signedChatResponse((request, body) => {
      const recipientPublicKey = request.headers.get('x-client-pub-key') ?? '';
      const encrypt = (plaintext: string) =>
        encryptE2eeText({ plaintext, recipientPublicKey });
      expect(request.headers.get('x-encrypt-all-fields')).toBe('true');
      expect(
        JSON.parse(Buffer.from(body).toString()).tools[0].function.name,
      ).not.toBe('weather');
      const tool = {
        index: 0,
        id: 'call_1',
        type: 'function',
        function: {
          name: encrypt('weather'),
          arguments: encrypt('{"city":"Shanghai"}'),
        },
      };
      const chunk = {
        id: 'chat-1',
        choices: [
          {
            index: 0,
            delta: { tool_calls: [tool] },
            finish_reason: 'tool_calls',
          },
        ],
      };
      return Buffer.from(`data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`);
    });
    const client = new InferenceClient(inferenceClientOptions(fixture.gateway));
    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'check the weather' }],
      stream: true,
      tools: [
        {
          type: 'function',
          function: { name: 'weather', parameters: { type: 'object' } },
        },
      ],
    });
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    expect(chunks[0].choices[0].delta.tool_calls?.[0].function).toEqual({
      name: 'weather',
      arguments: '{"city":"Shanghai"}',
    });
    await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
      id: 'chat-1',
    });
  });

  test('forwards web_context_search and decrypts its streamed result', async () => {
    const tools = [{ type: 'web_context_search' }];
    const fixture = signedChatResponse((request, body) => {
      expect(JSON.parse(Buffer.from(body).toString()).tools).toEqual(tools);
      const recipientPublicKey = request.headers.get('x-client-pub-key') ?? '';
      const result = {
        tool_call_id: 'call_search',
        name: 'web_context_search',
        status: 'completed',
        output: encryptE2eeText({
          plaintext: 'NEAR AI search result',
          recipientPublicKey,
        }),
      };
      const chunk = {
        id: 'chat-1',
        choices: [{ delta: { nearai_tool_result: result } }],
      };
      return Buffer.from(`data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`);
    });
    const client = new InferenceClient(inferenceClientOptions(fixture.gateway));
    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'Search for NEAR AI.' }],
        stream: true,
        tools,
      }),
    );
    await expect(response.text()).resolves.toContain(
      '"output":"NEAR AI search result"',
    );
  });

  test('inference retry: decryption failure does not replay Chat', async () => {
    const fixture = signedChatResponse(
      Buffer.from(
        JSON.stringify({
          id: 'chatcmpl-tampered',
          choices: [
            {
              message: { role: 'assistant', content: 'not-a-valid-ciphertext' },
            },
          ],
        }),
      ),
      'application/json',
    );
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      maxRetries: 2,
    });

    await expect(
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      ),
    ).rejects.toMatchObject({
      failure: {
        code: 'e2ee.decryption_failed',
        details: { field: 'choices[0].message.content' },
      },
    });
    await expect(
      client.verifyResponse('chatcmpl-tampered'),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(fixture.signatureCalls()).toBe(0);
    expect(fixture.sends()).toBe(1);
  });

  test('returns non-success Chat responses without decrypting them', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (!isChatCompletionRequest(input)) {
        return gateway.fetch(input, init);
      }
      return new Response(JSON.stringify({ error: { message: 'try later' } }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      });
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toEqual({
      error: { message: 'try later' },
    });
  });

  test.each([undefined, false])(
    'keeps verification and model routing with e2ee=%s',
    async (e2ee) => {
      const gateway = createTestGateway();
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee,
      });
      const richContent = [{ type: 'text', text: 'plain Chat payload' }];

      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: richContent }] }),
      );

      const completion = await response.json();
      expect(completion).toMatchObject({
        choices: [{ message: { content: 'plaintext response' } }],
      });
      await expect(client.verifyResponse(completion.id)).resolves.toMatchObject(
        {
          signatureKind: 'provider_tee',
          signature: { signer: { signingAlgo: 'ed25519' } },
        },
      );
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: 1,
        completionRequests: 1,
      });
      const request = gateway.state.completionRequestsSeen[0];
      expect(request.body.messages).toEqual([
        { role: 'user', content: richContent },
      ]);
      expect(request.headers.get('x-signing-algo')).toBeNull();
      expect(request.headers.get('x-client-pub-key')).toBeNull();
      expect(request.headers.get('x-model-pub-key')).toBe(
        keyHex(keyPair(2).publicKey),
      );
    },
  );

  test('a rejected model policy neither authorizes Chat nor populates the cache', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const cause = new Error('deployment is not approved');
    const deployment = jest.fn().mockRejectedValue(cause);
    const options = inferenceClientOptions(gateway);
    const client = new InferenceClient({
      ...options,
      modelVerification: {
        ...options.modelVerification,
        policy: { deployment },
      },
    });
    const expected = { failure: { code: 'policy.deployment_rejected' }, cause };
    await expect(client.verifyDeployment(model)).rejects.toMatchObject(
      expected,
    );
    await expect(
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      ),
    ).rejects.toMatchObject(expected);
    expect(deployment).toHaveBeenCalledTimes(2);
    expect(gateway.state.modelAttestationRequests).toBe(2);
    expect(gateway.state.completionRequests).toBe(0);
  });

  test('shares a failed preflight across callers and retries with fresh evidence', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const failure = new VerificationError({
      code: 'quote.verification_failed',
      details: { reason: 'invalid_quote' },
    });
    const intel = jest.fn(gateway.tdxQuoteVerifier);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      gatewayVerification: { verifiers: { cpu: { intel } } },
      modelVerification: {
        verifiers: {
          cpu: {
            intel: () => {
              throw failure;
            },
          },
        },
      },
    });

    const [first, concurrent] = await Promise.all([
      client.verifyDeployment(model).catch(getSdkError),
      client.verifyDeployment(model).catch(getSdkError),
    ]);
    expect(intel).toHaveBeenCalledTimes(1);
    const expectedFailure = (index: number) => ({
      failure: failure.failure,
      partialResult: {
        gateway: { report: { intelQuote: intel.mock.calls[index][0] } },
        models: [],
      },
    });
    expect(first).toMatchObject(expectedFailure(0));
    expect(concurrent).toMatchObject(expectedFailure(0));

    const second = await client
      .fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      )
      .catch(getSdkError);

    expect(intel).toHaveBeenCalledTimes(2);
    expect(failure.partialResult).toBeUndefined();
    expect(second).toMatchObject(expectedFailure(1));
    expect(gateway.state.completionRequests).toBe(0);
  });

  test.each(['http', 'empty'] as const)(
    'does not fall back to Gateway-only when NEAR evidence is %s',
    async (failure) => {
      const gateway = createTestGateway();
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        const url = new URL(request.url);
        if (
          url.pathname === '/v1/attestation/report' &&
          url.searchParams.has('model')
        ) {
          expect(url.searchParams.get('provider')).toBe('near');
          return Promise.resolve(
            failure === 'http'
              ? new Response('', { status: 503 })
              : jsonResponse({ model_attestations: [] }),
          );
        }
        return gateway.fetch(request);
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });

      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [] }),
        ),
      ).rejects.toMatchObject({
        failure: {
          code:
            failure === 'http'
              ? 'api.http_status'
              : 'policy.model_attestation_required',
        },
      });
      expect(gateway.state.completionRequests).toBe(0);
    },
  );

  test('encrypts rich content and forwards other Chat fields to the Gateway', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const richContent = [
      { type: 'text', text: 'describe this image' },
      {
        type: 'image_url',
        image_url: { url: 'https://example.test/image.png' },
      },
    ];

    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [
          {
            role: 'user',
            content: richContent,
            provider_message_option: { detail: 'high' },
          },
        ],
        response_format: { type: 'json_object' },
        provider_request_option: { priority: 'normal' },
        tools: [
          { type: 'web_context_search' },
          { type: 'provider_extension', setting: 'enabled' },
        ],
      }),
    );

    expect(JSON.parse(gateway.state.decryptedRequestContent[0] ?? '')).toEqual(
      richContent,
    );
    expect(gateway.state.completionRequestsSeen[0]?.body).toMatchObject({
      response_format: { type: 'json_object' },
      provider_request_option: { priority: 'normal' },
      tools: [
        { type: 'web_context_search' },
        { type: 'provider_extension', setting: 'enabled' },
      ],
      messages: [
        {
          provider_message_option: { detail: 'high' },
        },
      ],
    });
    expect(
      gateway.state.completionRequestsSeen[0]?.headers.get(
        'x-encrypt-all-fields',
      ),
    ).toBe('true');
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 1,
    });
  });

  test('Gateway-only verification does not initialize model hardware', async () => {
    const gateway = createTestGateway({
      providerType: 'external',
      attestationSupported: false,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: false,
      modelVerification: {
        verifiers: {
          get cpu(): never {
            throw new Error('unused model CPU');
          },
          get gpu(): never {
            throw new Error('unused model GPU');
          },
        },
      },
    });
    await client.verifyDeployment(model);
    expect(gateway.state.modelAttestationRequests).toBe(0);
  });

  test('rejects unsupported paths before it fetches attestation evidence', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await expect(
      client.fetch(
        `${baseUrl}responses/resp_fixture`,
        chatRequest({ input: 'hello model' }),
      ),
    ).rejects.toMatchObject({
      failure: { code: 'api.invalid_input', details: { field: 'request' } },
    });
    expect(gateway.state.gatewayAttestationRequests).toBe(0);
    expect(gateway.state.modelAttestationRequests).toBe(0);
  });

  describe.each([
    { providerType: 'external', attestationSupported: false },
    { providerType: 'chutes', attestationSupported: true },
    { providerType: 'vllm', attestationSupported: false },
  ])('Gateway-only $providerType models', (metadata) => {
    test.each([
      { entrypoint: 'fetch', stream: false, configuration: 'empty' },
      { entrypoint: 'fetch', stream: true, configuration: 'backends' },
      { entrypoint: 'chat', stream: false, configuration: 'backends' },
      { entrypoint: 'chat', stream: true, configuration: 'empty' },
    ])(
      'verifies plaintext with $entrypoint (stream=$stream, model verification=$configuration)',
      async ({ entrypoint, stream, configuration }) => {
        const gateway = createTestGateway(metadata);
        const tdxQuote = jest.fn(gateway.tdxQuoteVerifier);
        const gpuEvidence = jest.fn();
        jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(createSignatureFetch(gateway, 'gateway'));
        const client = new InferenceClient({
          ...inferenceClientOptions(gateway),
          e2ee: false,
          modelVerification:
            configuration === 'empty'
              ? {}
              : {
                  verifiers: {
                    cpu: { intel: tdxQuote },
                    gpu: { nvidia: gpuEvidence },
                  },
                },
          headers: {
            [aggregatorHeader.name]: aggregatorHeader.value,
            'x-model-pub-key': 'stale-default-key',
          },
        });
        const headers = {
          'content-type': 'application/json',
          'x-model-pub-key': 'stale-request-key',
          'x-signing-algo': 'ed25519',
          'x-client-pub-key': 'stale-client-key',
          'x-encryption-version': '2',
          'x-encrypt-all-fields': 'true',
        };
        const body = {
          model,
          messages: [{ role: 'user' as const, content: 'UTF-8: A é € 🌍' }],
        };
        let completionId: string;
        if (entrypoint === 'fetch') {
          const response = await client.fetch(`${baseUrl}chat/completions`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ ...body, stream }, null, 2),
          });
          if (stream) {
            expect(await response.text()).toContain('plaintext response');
            completionId = 'chatcmpl-stream';
          } else {
            const completion = await response.json();
            expect(completion.choices[0].message.content).toBe(
              'plaintext response',
            );
            completionId = completion.id;
          }
        } else if (stream) {
          const completion = await client.chat.completions.create(
            { ...body, stream: true },
            { headers },
          );
          completionId = '';
          let content = '';
          for await (const event of completion) {
            completionId = event.id;
            content += event.choices[0]?.delta.content ?? '';
          }
          expect(content).toBe('plaintext response');
        } else {
          const completion = await client.chat.completions.create(body, {
            headers,
          });
          expect(completion.choices[0].message.content).toBe(
            'plaintext response',
          );
          completionId = completion.id;
        }
        await expect(
          client.verifyResponse(completionId),
        ).resolves.toMatchObject({
          id: completionId,
          signatureKind: 'gateway',
          attestation: {
            signer: { signingAddress: keyHex(keyPair(1).publicKey) },
          },
        });
        expect(gateway.state).toMatchObject({
          gatewayAttestationRequests: 1,
          metadataModels: [model],
          modelAttestationRequests: 0,
          completionRequests: 1,
        });
        const sent = gateway.state.completionRequestsSeen[0];
        expect(sent.body.messages).toEqual([
          { role: 'user', content: 'UTF-8: A é € 🌍' },
        ]);
        for (const name of [
          'x-model-pub-key',
          'x-signing-algo',
          'x-client-pub-key',
          'x-encryption-version',
          'x-encrypt-all-fields',
        ])
          expect(sent.headers.has(name)).toBe(false);
        expect(sent.headers.get('x-no-aliasing')).toBe('true');
        expect(tdxQuote).not.toHaveBeenCalled();
        expect(gpuEvidence).not.toHaveBeenCalled();
      },
    );

    test('uses pinned metadata and Gateway OHTTP for JSON and SSE without model evidence', async () => {
      const gateway = createTestGateway(metadata);
      const endpoint = await createOhttpEndpoint({
        fetch: createSignatureFetch(gateway, 'gateway'),
        signingKey: keyPair(1),
      });
      mockNodeGatewayAttestation({
        gateway: { ...gateway, fetch: endpoint.fetch },
      });
      const pinnedFetch = jest.fn(endpoint.fetch);
      const rawFetch = jest.spyOn(globalThis, 'fetch');
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(gateway),
          e2ee: false,
          ohttp: true,
          signingAlgo: 'ed25519',
        },
        pinnedFetch,
      );

      const completion = await client.chat.completions.create({
        model,
        messages: [],
      });
      await expect(client.verifyResponse(completion.id)).resolves.toMatchObject(
        {
          signatureKind: 'gateway',
        },
      );
      const stream = await client.chat.completions.create({
        model,
        messages: [],
        stream: true,
      });
      let id = '';
      let content = '';
      for await (const event of stream) {
        id = event.id;
        content += event.choices[0]?.delta.content ?? '';
      }
      expect(content).toBe('plaintext response');
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        signatureKind: 'gateway',
      });
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        metadataModels: [model],
        modelAttestationRequests: 0,
      });
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(rawFetch).not.toHaveBeenCalled();
      expect(
        pinnedFetch.mock.calls.map(
          ([request]) => new URL((request as Request).url).pathname,
        ),
      ).toEqual([
        `/v1/model/${model}`,
        '/ohttp',
        `/v1/signature/${completion.id}`,
        '/ohttp',
        `/v1/signature/${id}`,
      ]);
    });

    test.each(['tampered', 'provider_tee'] as const)(
      'rejects a %s receipt',
      async (receipt) => {
        const gateway = createTestGateway(metadata);
        const signatureFetch = createSignatureFetch(
          gateway,
          receipt === 'provider_tee' ? 'provider_tee' : 'gateway',
        );
        jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(async (input, init) => {
            const request = new Request(input, init);
            const response = await signatureFetch(request);
            if (
              receipt === 'tampered' &&
              new URL(request.url).pathname.startsWith('/v1/signature/')
            ) {
              return jsonResponse({
                ...(await response.json()),
                signature: '00'.repeat(64),
              });
            }
            return response;
          });
        const client = new InferenceClient({
          ...inferenceClientOptions(gateway),
          e2ee: false,
        });
        const completion = await client.chat.completions.create({
          model,
          messages: [],
        });

        await expect(
          client.verifyResponse(completion.id),
        ).rejects.toMatchObject({
          failure: {
            code:
              receipt === 'tampered'
                ? 'signature.invalid'
                : 'signature.kind_mismatch',
          },
        });
      },
    );

    test.each([
      { name: 'field encryption', options: { e2ee: true } },
      {
        name: 'Golden Measurements',
        options: { goldenMeasurements: jest.fn() },
      },
      {
        name: 'deployment policy',
        options: {
          modelVerification: { policy: { deployment: () => undefined } },
        },
      },
      {
        name: 'model evidence policy',
        options: { modelVerification: { policy: {} } },
      },
    ])('rejects explicit $name requirements', async ({ options }) => {
      const gateway = createTestGateway(metadata);
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
        ...options,
      });

      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [] }),
        ),
      ).rejects.toMatchObject({
        failure: { code: 'policy.model_attestation_required' },
      });
      if (options.goldenMeasurements)
        expect(options.goldenMeasurements).not.toHaveBeenCalled();
      expect(gateway.state).toMatchObject({
        metadataModels: [model],
        modelAttestationRequests: 0,
        completionRequests: 0,
      });
    });

    test.each(['http', 'schema'] as const)(
      'does not fall back when catalog %s fails',
      async (failure) => {
        const gateway = createTestGateway(metadata);
        jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(async (input, init) => {
            const request = new Request(input, init);
            if (new URL(request.url).pathname.startsWith('/v1/model/')) {
              return failure === 'http'
                ? new Response('', { status: 503 })
                : jsonResponse({ metadata: {} });
            }
            return gateway.fetch(request);
          });
        const client = new InferenceClient({
          ...inferenceClientOptions(gateway),
          e2ee: false,
        });

        const error = await client
          .fetch(`${baseUrl}chat/completions`, chatRequest({ messages: [] }))
          .catch(getSdkError);
        expect(error).toMatchObject({
          failure: {
            code:
              failure === 'http' ? 'api.http_status' : 'api.invalid_response',
          },
          partialResult: {
            gateway: {
              signer: { signingAddress: keyHex(keyPair(1).publicKey) },
            },
            models: [],
          },
        });
        expect(JSON.stringify(error)).not.toContain('intelQuote');
        expect(gateway.state.gatewayAttestationRequests).toBe(1);
        expect(gateway.state.modelAttestationRequests).toBe(0);
        expect(gateway.state.completionRequests).toBe(0);
      },
    );
  });

  describe.each(['browser', 'Node'] as const)(
    '%s Gateway authentication boundary',
    (runtime) => {
      test('does not send credentials after rejected Gateway verification and can retry', async () => {
        const gateway = createTestGateway();
        const providerFetch = createSignatureFetch(gateway);
        jest.spyOn(globalThis, 'fetch').mockImplementation(providerFetch);
        const failure = new VerificationError({ code: 'policy.debug_enabled' });
        let rejectGateway = true;
        const options: InferenceClientBaseOptions = {
          ...inferenceClientOptions(gateway),
          apiKey: 'configured-key',
          gatewayVerification: {
            verifiers: {
              cpu: {
                intel: async (quote) => {
                  await Promise.resolve();
                  if (rejectGateway) throw failure;
                  return gateway.tdxQuoteVerifier(quote);
                },
              },
            },
          },
        };
        if (runtime === 'Node') mockNodeGatewayAttestation({ gateway });
        const client =
          runtime === 'Node'
            ? new TestNodeInferenceClient(options, providerFetch)
            : new InferenceClient(options);
        for (let attempt = 0; attempt < 2; attempt += 1) {
          const error = await client
            .verifyDeployment(model)
            .catch((cause: VerificationError) => cause);
          expect(error).toMatchObject({ failure: failure.failure });
          expect(error).not.toHaveProperty('partialResult', expect.anything());
          expect(gateway.state.metadataModels).toEqual([]);
          expect(gateway.state.modelAttestationRequests).toBe(0);
          expect(gateway.state.completionRequests).toBe(0);
        }
        rejectGateway = false;
        await client.verifyDeployment(model);
        const completion = await client.chat.completions.create({
          model,
          messages: [{ role: 'user', content: 'hello after retry' }],
        });
        await client.verifyResponse(completion.id);
        expect(gateway.state.gatewayAttestationRequests).toBe(3);
        expect(gateway.state.completionRequests).toBe(1);
      });
    },
  );

  describe('Node inference client', () => {
    test('uses E2EE v4 on the first Chat when no version is specified', async () => {
      const gateway = createTestGateway();
      mockNodeGatewayAttestation({ gateway });
      const { baseUrl, gatewayVerification, modelVerification, headers } =
        inferenceClientOptions(gateway);
      const versions: (string | null)[] = [];
      const client = new TestNodeInferenceClient(
        {
          baseUrl,
          gatewayVerification,
          modelVerification,
          headers,
          e2ee: true,
        },
        async (input, init) => {
          const request = new Request(input, init);
          if (new URL(request.url).pathname !== '/v1/chat/completions')
            return gateway.fetch(request);
          versions.push(request.headers.get('x-encryption-version'));
          return new Response(null, { status: 400 });
        },
      );
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [] }),
      );
      expect(response.status).toBe(400);
      expect(versions).toEqual(['4']);
      expect(gateway.state.gatewayAttestationRequests).toBe(1);
      expect(gateway.state.modelAttestationRequests).toBe(1);
    });

    test('waits for Gateway verification before sending model credentials and Chat', async () => {
      const gateway = createTestGateway();
      const unpinnedFetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Unexpected unpinned Gateway request'));
      const capturedPeerSpkiFingerprints = mockNodeGatewayAttestation({
        gateway,
      });
      let releaseGatewayVerification: () => void = () => {};
      const gatewayVerificationPending = new Promise<void>((resolve) => {
        releaseGatewayVerification = resolve;
      });
      let notifyGatewayStarted: () => void = () => {};
      const gatewayStarted = new Promise<void>((resolve) => {
        notifyGatewayStarted = resolve;
      });
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(gateway),
          gatewayVerification: {
            verifiers: {
              cpu: {
                intel: async (quote) => {
                  notifyGatewayStarted();
                  await gatewayVerificationPending;
                  return gateway.tdxQuoteVerifier(quote);
                },
              },
            },
          },
          modelVerification: {
            verifiers: {
              cpu: { intel: gateway.tdxQuoteVerifier },
            },
          },
        },
        gateway.fetch,
      );

      const preverification = client.verifyDeployment(model);
      const completion = client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
      });
      await gatewayStarted;
      expect(gateway.state.metadataModels).toEqual([]);
      expect(gateway.state.modelAttestationRequests).toBe(0);
      expect(gateway.state.completionRequests).toBe(0);
      expect(client.pinnedSpkiFingerprints).toEqual([]);

      releaseGatewayVerification();
      const result = await preverification;
      expect(result.gateway.tlsBinding).toEqual({
        kind: 'attested',
        spkiFingerprint: tlsFingerprint,
      });
      await completion;

      expect(capturedPeerSpkiFingerprints).toEqual([true]);
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(gateway.state.gatewayAttestationIncludeSpkiFingerprints).toEqual([
        true,
      ]);
      expect(gateway.state.gatewayAttestationRequests).toBe(1);
      expect(gateway.state.modelAttestationRequests).toBe(1);
      expect(gateway.state.completionRequests).toBe(1);
      expect(unpinnedFetch).not.toHaveBeenCalled();
    });

    test('uses the pinned transport for model evidence, completion, and its response signature', async () => {
      const gateway = createTestGateway();
      const providerFetch = createSignatureFetch(gateway);
      const pinnedPaths: string[] = [];
      const pinnedFetch: typeof globalThis.fetch = async (input, init) => {
        const url =
          input instanceof Request ? input.url : new URL(input).toString();
        pinnedPaths.push(new URL(url).pathname);
        return providerFetch(input, init);
      };
      jest.spyOn(globalThis, 'fetch').mockImplementation(async () => {
        throw new Error('Unexpected unpinned Gateway request');
      });
      mockNodeGatewayAttestation({ gateway });
      const client = new TestNodeInferenceClient(
        inferenceClientOptions(gateway),
        pinnedFetch,
      );

      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      );
      await response.text();
      await client.verifyResponse('chatcmpl-test');

      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(pinnedPaths).toEqual([
        `/v1/model/${model}`,
        '/v1/attestation/report',
        '/v1/chat/completions',
        '/v1/signature/chatcmpl-test',
      ]);
    });

    test('can disable Gateway TLS binding for an aggregator or proxy', async () => {
      const gateway = createTestGateway();
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const capturedPeerSpkiFingerprints = mockNodeGatewayAttestation({
        gateway,
      });
      const client = new NodeInferenceClient({
        ...inferenceClientOptions(gateway),
        gatewayVerification: {
          includeSpkiFingerprint: false,
          verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
        },
      });

      await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      );

      expect(capturedPeerSpkiFingerprints).toEqual([false]);
      expect(gateway.state.gatewayAttestationIncludeSpkiFingerprints).toEqual([
        false,
      ]);
      expect(gateway.state.completionRequests).toBe(1);
    });

    test('blocks the completion when the Gateway TLS peer does not match', async () => {
      const gateway = createTestGateway();
      const unpinnedFetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Unexpected unpinned Gateway request'));
      const peerSpkiFingerprint = '44'.repeat(32);
      mockNodeGatewayAttestation({
        gateway,
        peerSpkiFingerprint,
      });
      const client = new TestNodeInferenceClient(
        inferenceClientOptions(gateway),
        gateway.fetch,
      );

      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
        ),
      ).rejects.toMatchObject({
        failure: { code: 'binding.spki_fingerprint_mismatch' },
      });
      // A rejected peer is never used for authenticated evidence requests.
      expect(client.pinnedSpkiFingerprints).toEqual([]);
      expect(gateway.state.metadataModels).toEqual([]);
      expect(gateway.state.modelAttestationRequests).toBe(0);
      expect(gateway.state.completionRequests).toBe(0);
      expect(unpinnedFetch).not.toHaveBeenCalled();
    });

    test('requires an observed TLS fingerprint before fetching model evidence', async () => {
      const gateway = createTestGateway();
      jest
        .spyOn(nodeHttps, 'requestGatewayAttestation')
        .mockImplementation(async (request) => ({
          response: await gateway.fetch(request),
        }));
      const client = new TestNodeInferenceClient(
        inferenceClientOptions(gateway),
        gateway.fetch,
      );

      await expect(client.verifyDeployment(model)).rejects.toMatchObject({
        failure: { code: 'binding.spki_fingerprint_required' },
      });
      expect(client.pinnedSpkiFingerprints).toEqual([]);
      expect(gateway.state.metadataModels).toEqual([]);
      expect(gateway.state.modelAttestationRequests).toBe(0);
      expect(gateway.state.completionRequests).toBe(0);
    });
  });
});

describe('ECDSA Chat', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test.each([
    { signatureKind: 'provider_tee', e2ee: true, stream: false },
    { signatureKind: 'provider_tee', e2ee: false, stream: true },
    { signatureKind: 'gateway', e2ee: false, stream: false },
    { signatureKind: 'gateway', e2ee: true, stream: true },
  ] as const)(
    'verifies ECDSA Chat and its original evidence group (e2ee=$e2ee, stream=$stream, kind=$signatureKind)',
    async ({ e2ee, stream, signatureKind }) => {
      const gateway = createEcdsaGateway({
        signatureKind,
        modelReportCount: 2,
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const client = new InferenceClient({
        baseUrl,
        headers: { authorization: 'Bearer test-token' },
        signingAlgo: 'ecdsa',
        e2ee,
        e2eeVersion: 3,
        gatewayVerification: {
          verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
        },
        modelVerification: {
          verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
        },
      });
      const preflight = await client.verifyDeployment(model);
      expect(preflight.models).toHaveLength(2);
      const response = await client.fetch(`${baseUrl}chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          model,
          stream,
          messages: [{ role: 'user', content: 'private ECDSA request' }],
        }),
      });
      const plaintext = await response.text();
      if (stream) {
        expect(plaintext).toContain('"content":"private ECDSA response"');
        expect(plaintext).toContain('data: [DONE]');
      } else {
        expect(JSON.parse(plaintext)).toMatchObject({
          choices: [{ message: { content: 'private ECDSA response' } }],
        });
      }
      const receipt = await client.verifyResponse('chatcmpl-ecdsa');
      expect(receipt.signatureKind).toBe(signatureKind);
      if (receipt.signatureKind === 'provider_tee') {
        expect(receipt.attestations).toEqual(preflight.models);
      } else {
        expect(receipt.attestation).toEqual(preflight.gateway);
        expect(receipt).not.toHaveProperty('attestations');
      }
      expect(gateway.state.decryptedPrompts).toEqual(['private ECDSA request']);
      expect(gateway.state.attestationAlgorithms).toEqual(['ecdsa', 'ecdsa']);
      expect(gateway.state.signatureAlgorithms).toEqual(['ecdsa']);
      expect(gateway.state.completionHeaders).toHaveLength(1);
      const headers = gateway.state.completionHeaders[0];
      expect(headers.get('x-model-pub-key')).toBe(modelPublicKey);
      expect(headers.get('x-encryption-version')).toBe(e2ee ? '3' : null);
      if (e2ee) {
        expect(headers.get('x-signing-algo')).toBe('ecdsa');
        expect(headers.get('x-client-pub-key')).toHaveLength(128);
        expect(headers.get('x-encrypt-all-fields')).toBe('true');
      } else {
        expect(headers.has('x-signing-algo')).toBe(false);
        expect(headers.has('x-client-pub-key')).toBe(false);
        expect(headers.has('x-encrypt-all-fields')).toBe(false);
      }
    },
  );
});
