import { Buffer } from 'node:buffer';
import { InferenceClient, VerificationError } from '../src/browser';
import type { InferenceClientBaseOptions } from '../src/client/inference-client';
import { InferenceClient as NodeInferenceClient } from '../src/node';
import * as nodeHttps from '../src/node/https';
import { tlsFingerprint } from './fixtures';
import {
  aggregatorHeader,
  baseUrl,
  chatRequest,
  createSignatureFetch,
  createTestGateway,
  encryptE2eeText,
  inferenceClientOptions,
  isChatCompletionRequest,
  keyHex,
  keyPair,
  mockNodeGatewayAttestation,
  mockProviderSignatures,
  model,
  signedChatResponse,
  TestNodeInferenceClient,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

const gatewayApiKey = 'gateway-api-key';

describe('inference client', () => {
  afterEach(() => {
    jest.restoreAllMocks();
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

    test.each([false, true])(
      'signature pin mismatch only invalidates the bound session (refreshed=%s)',
      async (refresh) => {
        const gateway = createTestGateway();
        const checks = mockNodeGatewayAttestation({ gateway });
        const client = new TestNodeInferenceClient(
          inferenceClientOptions(gateway),
          async (input, init) => {
            const request = new Request(input, init);
            if (new URL(request.url).pathname.startsWith('/v1/signature/'))
              throw new VerificationError({
                code: 'binding.spki_fingerprint_mismatch',
              });
            return gateway.fetch(request);
          },
        );
        const response = await client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
        );
        await response.text();
        if (refresh)
          await client.verifyDeployment(model, { forceRefresh: true });
        await expect(
          client.verifyResponse('chatcmpl-test'),
        ).rejects.toMatchObject({
          failure: { code: 'binding.spki_fingerprint_mismatch' },
        });
        await client.verifyDeployment(model);
        expect(checks).toHaveLength(2);
        expect(gateway.state.completionRequests).toBe(1);
      },
    );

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
