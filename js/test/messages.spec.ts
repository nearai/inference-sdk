import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import * as anthropic from '@anthropic-ai/sdk';
import streamCases from '../../test-fixtures/stream-receipts.json';
import {
  createMessage,
  createResponseReceipt,
  fetchCompletionSignature,
  getSdkError,
  InferenceClient,
  verifyDeployment,
  verifyResponse,
} from '../src/browser';
import { resolveCloudApiOptions } from '../src/cloud-api/connection';
import { createAnthropicResources } from '../src/providers/anthropic';
import { createEcdsaGateway } from './ecdsa-gateway-fixtures';
import { tlsFingerprint } from './fixtures';
import {
  baseUrl,
  chatRequest,
  chunkedBody,
  createTestGateway,
  inferenceClientOptions,
  jsonResponse,
  keyPair,
  mockNodeGatewayAttestation,
  model,
  signedStreamTail,
  TestNodeInferenceClient,
  verifyDeploymentOptions,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

describe('Messages API', () => {
  afterEach(() => jest.restoreAllMocks());

  function messagesGateway({
    streaming = false,
    tamper = false,
    providerReceipt = false,
    missingId = false,
    status = 200,
    tee = false,
    includeModelPublicKey = true,
    rawBody = undefined as Uint8Array | undefined,
  } = {}) {
    const gateway = createTestGateway({
      providerType: tee ? 'vllm' : 'openai',
      attestationSupported: tee,
      includeModelPublicKey,
    });
    const requests: Request[] = [];
    let signatureCalls = 0;
    let receipt: Record<string, string>;
    let raw = Buffer.from(
      rawBody ??
        readFileSync(
          resolve(
            __dirname,
            '../../test-fixtures/messages',
            streaming ? 'message.sse' : 'message.json',
          ),
        ),
    );
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (url.pathname === '/v1/messages') {
        gateway.expectRequestHeader(request);
        expect(gateway.state.gatewayAttestationRequests).toBeGreaterThan(0);
        expect(request.headers.get('x-no-aliasing')).toBe('true');
        expect(request.headers.has('x-client-pub-key')).toBe(false);
        expect(request.headers.has('x-model-pub-key')).toBe(false);
        expect(request.headers.has('x-api-key')).toBe(false);
        expect(request.headers.get('anthropic-version')).toBeTruthy();
        requests.push(request.clone());
        const body = new Uint8Array(await request.arrayBuffer());
        receipt = providerReceipt
          ? gateway.createProviderSignature(body, raw)
          : gateway.createGatewaySignature(body, raw);
        const visible = missingId
          ? Buffer.from(
              streaming
                ? 'event: response.output_item.added\ndata: {"id":"item-only","item":{"id":"msg_1"}}\n\n'
                : '{"output":[]}',
            )
          : tamper
            ? Buffer.from(raw.toString().replace('Hello', 'Altered'))
            : raw;
        return new Response(chunkedBody(visible, request.signal), {
          status,
          headers: {
            'content-type': streaming
              ? 'text/event-stream'
              : 'application/json',
          },
        });
      }
      if (url.pathname === '/v1/signature/msg_fixture') {
        signatureCalls++;
        return jsonResponse(receipt);
      }
      return gateway.fetch(request);
    };
    return {
      gateway,
      fetch,
      requests,
      setBody(body: string) {
        raw = Buffer.from(body);
      },
      signatureCalls: () => signatureCalls,
    };
  }

  test('Messages can verify a model without a routing key while Chat still requires it', async () => {
    const fixture = messagesGateway({
      tee: true,
      includeModelPublicKey: false,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient(
      verifyDeploymentOptions(fixture.gateway),
    );
    await client.messages.create({ model, messages: [], max_tokens: 1 });
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.gateway.state.modelAttestationRequests).toBe(1);
    const error = await client.chat.completions
      .create({ model, messages: [] })
      .catch(getSdkError);
    expect(error).toMatchObject({
      failure: { code: 'e2ee.model_public_key_required' },
    });
    expect(fixture.gateway.state.completionRequestsSeen).toHaveLength(0);
  });

  test('a streamed Messages receipt exposes its ID for offline verification', async () => {
    const fixture = messagesGateway({ streaming: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const config = verifyDeploymentOptions(fixture.gateway);
    const { gateway } = await verifyDeployment(model, config);
    const receipt = createResponseReceipt();
    const stream = await createMessage(
      {
        ...{
          model,
          messages: [{ role: 'user', content: 'hello' }],
          max_tokens: 128,
        },
        stream: true,
      },
      {
        baseUrl,
        headers: config.headers,
        receipt,
      },
    );
    const events = [];
    for await (const event of stream) events.push(event.type);
    expect(events.length).toBeGreaterThan(0);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
    const signature = await fetchCompletionSignature({
      baseUrl,
      headers: config.headers,
      completionId: receipt.id,
      signingAlgo: gateway.signer.signingAlgo,
    });
    await expect(
      verifyResponse(receipt, { signature, gateway }),
    ).resolves.toMatchObject({
      id: 'msg_fixture',
      signatureKind: 'gateway',
    });
    expect(fixture.signatureCalls()).toBe(1);
  });

  test('classifies SDK failures wrapped by the native Messages client without I/O', async () => {
    const fixture = messagesGateway();
    const network = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: true,
    });
    let caught: unknown;
    try {
      await client.messages.create({ model, messages: [], max_tokens: 1 });
    } catch (error) {
      caught = error;
    }
    expect(getSdkError(caught)?.failure.code).toBe('api.invalid_input');
    expect(network).not.toHaveBeenCalled();
  });

  test.each([false, true])(
    'preserves the original receipt after a duplicate ID (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const consume = async () => {
        const response = await client.fetch(
          `${baseUrl}messages`,
          chatRequest({ stream: streaming }),
        );
        return response.text();
      };
      await consume();
      const verified = await client.verifyResponse('msg_fixture');
      await expect(consume()).rejects.toMatchObject({
        failure: { code: 'api.duplicate_completion_id' },
      });
      expect(await client.verifyResponse('msg_fixture')).toEqual(verified);
      expect(fixture.signatureCalls()).toBe(1);
      expect(fixture.requests).toHaveLength(2);
    },
  );

  test.each([false, true])(
    'disables receipt retention with zero TTL (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        responseCacheTimeToLiveMs: 0,
      });
      for (let index = 0; index < 2; index += 1) {
        const response = await client.fetch(
          `${baseUrl}messages`,
          chatRequest({ stream: streaming }),
        );
        await response.text();
        await expect(
          client.verifyResponse('msg_fixture'),
        ).rejects.toMatchObject({
          failure: { code: 'api.completion_not_found' },
        });
      }
      expect(fixture.signatureCalls()).toBe(0);
    },
  );

  test.each([false, true])(
    'expires receipts before delayed cleanup and allows ID reuse (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const now = jest.spyOn(Date, 'now').mockReturnValue(1000);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        responseCacheTimeToLiveMs: 100,
      });
      const consume = async () => {
        const response = await client.fetch(
          `${baseUrl}messages`,
          chatRequest({ stream: streaming }),
        );
        await response.text();
      };
      await consume();
      await client.verifyResponse('msg_fixture');
      now.mockReturnValue(1100);
      await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      await consume();
      await client.verifyResponse('msg_fixture');
      expect(fixture.signatureCalls()).toBe(2);
    },
  );

  const messageStart =
    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\n';
  test.each(['duplicate', 'cleared', 'unknown', 'disabled'])(
    'malformed Messages stream respects the receipt cache (%s)',
    async (scenario) => {
      const fixture = messagesGateway({ streaming: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        ...(scenario === 'disabled' && { responseCacheTimeToLiveMs: 0 }),
      });
      const send = () =>
        client.fetch(`${baseUrl}messages`, chatRequest({ stream: true }));
      if (scenario === 'duplicate') {
        const first = await send();
        await first.text();
        await client.verifyResponse('msg_fixture');
      }
      fixture.setBody(
        scenario === 'unknown' ? 'data: invalid\n\n' : messageStart,
      );
      const response = await send();
      if (scenario === 'cleared') client.clearResponseCache();
      if (scenario === 'duplicate') {
        await expect(response.text()).rejects.toMatchObject({
          failure: { code: 'api.duplicate_completion_id' },
        });
        await expect(
          client.verifyResponse('msg_fixture'),
        ).resolves.toMatchObject({
          id: 'msg_fixture',
        });
        expect(fixture.signatureCalls()).toBe(1);
        expect(fixture.requests).toHaveLength(2);
      } else {
        await expect(response.text()).rejects.toMatchObject({
          failure: { code: 'api.invalid_response' },
        });
        await expect(
          client.verifyResponse('msg_fixture'),
        ).rejects.toMatchObject({
          failure: { code: 'api.completion_not_found' },
        });
        expect(fixture.signatureCalls()).toBe(0);
        expect(fixture.requests).toHaveLength(1);
      }
    },
  );

  test.each([
    ['missing', ''],
    ['truncated', 'event: message_stop\ndata: {"type":"message_stop"}'],
  ])('native Messages stream rejects a %s stop', async (_name, ending) => {
    const fixture = messagesGateway({
      streaming: true,
      rawBody: Buffer.from(messageStart + ending),
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const stream = await client.messages.create({
      model,
      messages: [{ role: 'user', content: 'Hello' }],
      max_tokens: 16,
      stream: true,
    });
    const events = stream[Symbol.asyncIterator]();
    await expect(events.next()).resolves.toMatchObject({
      done: false,
      value: { type: 'message_start' },
    });
    const invalid = { failure: { code: 'api.invalid_response' } };
    await expect(events.next()).rejects.toMatchObject(invalid);
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject(
      invalid,
    );
    expect(fixture.signatureCalls()).toBe(0);
  });

  test.each(streamCases.messages)(
    'Messages stream receipt: $name',
    async ({ ending, error }) => {
      const fixture = messagesGateway({
        streaming: true,
        rawBody: Buffer.concat([
          Buffer.from(messageStart + ending),
          error === null ? signedStreamTail : Buffer.alloc(0),
        ]),
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}messages`,
        chatRequest({ stream: true }),
      );
      const body = response.text();
      if (error === null) {
        await expect(body).resolves.toBe(messageStart + ending);
        await expect(
          client.verifyResponse('msg_fixture'),
        ).resolves.toMatchObject({
          id: 'msg_fixture',
          signatureKind: 'gateway',
        });
      } else {
        await expect(body).rejects.toMatchObject({
          failure: { code: error },
        });
        await expect(
          client.verifyResponse('msg_fixture'),
        ).rejects.toMatchObject({
          failure: { code: error },
        });
      }
      await expect(client.verifyResponse('other')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.signatureCalls()).toBe(error === null ? 1 : 0);
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each([
    { name: 'native JSON', streaming: false, ohttp: false },
    {
      name: 'native stream',
      streaming: true,
      ohttp: false,
    },
    { name: 'OHTTP stream', streaming: true, ohttp: true },
  ])('verifies exact bytes for $name', async (scenario) => {
    const { streaming, ohttp } = scenario;
    const fixture = messagesGateway({ streaming });
    const ecdsa =
      streaming && !ohttp
        ? createEcdsaGateway({ signatureKind: 'gateway' })
        : undefined;
    const requests = ecdsa?.state.requests ?? fixture.requests;
    const endpoint = ohttp
      ? await createOhttpEndpoint({
          fetch: fixture.fetch,
          signingKey: keyPair(1),
        })
      : undefined;
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(endpoint?.fetch ?? ecdsa?.fetch ?? fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      ...(ecdsa
        ? {
            ohttp: false,
            signingAlgo: 'ecdsa',
            gatewayVerification: {
              verifiers: { cpu: { intel: ecdsa.tdxQuoteVerifier } },
            },
            modelVerification: {
              verifiers: { cpu: { intel: ecdsa.tdxQuoteVerifier } },
            },
          }
        : { ohttp, signingAlgo: 'ed25519' }),
    });
    const messages: anthropic.Anthropic.MessageParam[] = [
      {
        role: 'assistant',
        content: [
          { type: 'tool_use', id: 'prior', name: 'weather', input: {} },
        ],
      },
      {
        role: 'user',
        content: [
          {
            type: 'tool_result',
            tool_use_id: 'prior',
            content: '{"temperature":20}',
          },
        ],
      },
    ];
    if (streaming) {
      const events = [];
      const stream = await client.messages.create({
        model,
        messages,
        max_tokens: 128,
        stream: true,
      });
      for await (const event of stream) {
        events.push(event);
        if (event.type === 'message_stop') break;
      }
      expect(events.map((event) => event.type)).toContain(
        'content_block_delta',
      );
      expect(events.at(-1)).toMatchObject({
        type: 'message_stop',
      });
    } else {
      const response = await client.messages.create({
        model,
        messages,
        max_tokens: 128,
      });
      expect(response.id).toBe('msg_fixture');
      expect(response.content[1]).toMatchObject({
        type: 'tool_use',
        input: { city: 'Beijing' },
      });
    }
    expect(await requests[0].json()).toMatchObject({
      messages,
      max_tokens: 128,
    });
    await expect(client.verifyResponse('msg_fixture')).resolves.toMatchObject({
      id: 'msg_fixture',
      signatureKind: 'gateway',
      signature: { signer: { signingAlgo: ecdsa ? 'ecdsa' : 'ed25519' } },
    });
    await expect(client.verifyResponse('toolu_fixture')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(requests).toHaveLength(1);
    if (endpoint)
      expect(
        endpoint.requests.some(
          (request) => new URL(request.url).pathname === '/ohttp',
        ),
      ).toBe(true);
  });

  test('preserves Node TLS pinning for Messages', async () => {
    const fixture = messagesGateway();
    mockNodeGatewayAttestation({ gateway: fixture.gateway });
    const client = new TestNodeInferenceClient(
      { ...inferenceClientOptions(fixture.gateway), e2ee: false },
      fixture.fetch,
    );
    const response = await client.messages.create({
      model,
      messages: [{ role: 'user', content: 'Hello' }],
      max_tokens: 128,
    });
    await expect(client.verifyResponse(response.id)).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
  });

  test.each([false, true])(
    'rejects tampered bytes (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming, tamper: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}messages`,
        chatRequest({ input: 'Hello', stream: streaming }),
      );
      await response.text();
      await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
        failure: { code: 'signature.payload_mismatch' },
      });
    },
  );

  test('requires a Gateway receipt even when model evidence was verified', async () => {
    const fixture = messagesGateway({ providerReceipt: true, tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const request = {
      model,
      messages: [{ role: 'user' as const, content: 'Hello' }],
      max_tokens: 128,
    };
    const error = { failure: { code: 'signature.kind_mismatch' } };
    await client.messages.create(request);
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject(
      error,
    );

    const deployment = await client.verifyDeployment(model);
    const { headers } = inferenceClientOptions(fixture.gateway);
    const receipt = createResponseReceipt();
    await createMessage(request, { baseUrl, headers, receipt });
    await expect(
      verifyResponse(receipt, { baseUrl, headers, ...deployment }),
    ).rejects.toMatchObject(error);
  });

  test.each([false, true])(
    'rejects messages without a response ID (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming, missingId: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}messages`,
        chatRequest({ input: 'Hello', stream: streaming }),
      );
      await expect(response.text()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
    },
  );

  test('passes HTTP errors through without creating a receipt', async () => {
    const fixture = messagesGateway({ status: 400 });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(
      client.messages.create({
        model,
        messages: [{ role: 'user', content: 'Hello' }],
        max_tokens: 128,
      }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
  });

  test('rejects E2EE, history and foreign URLs before network I/O', async () => {
    const fixture = messagesGateway();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const options = inferenceClientOptions(fixture.gateway);
    const plain = new InferenceClient({ ...options, e2ee: false });
    const encrypted = new InferenceClient(options);
    for (const [client, url] of [
      [encrypted, `${baseUrl}messages`],
      [plain, `${baseUrl}messages/msg_fixture`],
      [plain, 'https://other.test/v1/messages'],
    ] as const) {
      await expect(
        client.fetch(url, chatRequest({ input: 'Hello' })),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  test('cannot verify after the Anthropic SDK rejects an error header', async () => {
    const fixture = messagesGateway({
      streaming: true,
      rawBody: Buffer.from(
        `${messageStart}event: error\ndata: {"type":"message_stop"}\n\n`,
      ),
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const stream = await client.messages.create({
      model,
      max_tokens: 16,
      messages: [{ role: 'user', content: 'Hello' }],
      stream: true,
    });
    await expect(
      (async () => {
        for await (const event of stream) {
          expect(event.type).toBe('message_start');
        }
      })(),
    ).rejects.toBeInstanceOf(anthropic.Anthropic.APIError);
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
    expect(fixture.signatureCalls()).toBe(0);
    expect(fixture.requests).toHaveLength(1);
  });

  test('preserves custom prefixes and Anthropic headers', async () => {
    const cloud = resolveCloudApiOptions({
      baseUrl: 'https://gateway.test/custom/api/',
      headers: { 'anthropic-version': '2026-10-21' },
    });
    const send = jest.fn(async (_request: Request) =>
      jsonResponse({ id: 'msg_custom', type: 'message', content: [] }),
    );
    const { messages } = createAnthropicResources({
      cloud,
      jsonReceiptId: jest.fn(),
      startRequest: () => send,
    });
    await messages.create(
      { model, max_tokens: 8, messages: [{ role: 'user', content: 'Hello' }] },
      {
        headers: {
          'anthropic-version': '2023-06-01',
          'anthropic-beta': 'test-beta',
        },
      },
    );
    const [request] = send.mock.calls[0];
    expect(request.url).toBe('https://gateway.test/custom/api/messages');
    expect(request.headers.get('anthropic-beta')).toBe('test-beta');
    expect(request.headers.get('anthropic-version')).toBe('2023-06-01');
    await messages.create({
      model,
      max_tokens: 8,
      messages: [{ role: 'user', content: 'Hello' }],
    });
    const [defaults] = send.mock.calls[1];
    expect(defaults.headers.get('anthropic-version')).toBe('2026-10-21');
  });

  test('does not verify a cancelled Messages stream', async () => {
    const fixture = messagesGateway({ streaming: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const controller = new AbortController();
    const stream = await client.messages.create(
      {
        model,
        messages: [{ role: 'user', content: 'Hello' }],
        max_tokens: 16,
        stream: true,
      },
      { signal: controller.signal },
    );
    for await (const event of stream) {
      if (event.type === 'message_start') {
        controller.abort();
        break;
      }
    }
    expect(fixture.requests[0].signal.aborted).toBe(true);
    await expect(client.verifyResponse('msg_fixture')).rejects.toBeDefined();
    expect(fixture.signatureCalls()).toBe(0);
  });
});
