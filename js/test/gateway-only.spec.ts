import {
  InferenceClient,
  VerificationError,
  getSdkError,
} from '../src/browser';
import type { InferenceClientBaseOptions } from '../src/client/inference-client';
import { tlsFingerprint } from './fixtures';
import {
  TestNodeInferenceClient,
  aggregatorHeader,
  baseUrl,
  chatRequest,
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  jsonResponse,
  keyHex,
  keyPair,
  mockNodeGatewayAttestation,
  model,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

describe('Gateway-only verification', () => {
  afterEach(() => {
    jest.restoreAllMocks();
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
});
