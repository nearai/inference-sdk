import { InferenceClient, type SigningIdentity } from '../src/browser';
import {
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  isChatCompletionRequest,
  mockProviderSignatures,
  model,
} from './inference-client-fixtures';

describe('receipt storage and verification', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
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
});
