import {
  InferenceClient,
  VerificationError,
  getSdkError,
  type AttestationVerificationResult,
} from '../src/browser';
import { appCompose } from './fixtures';
import {
  baseUrl,
  chatRequest,
  createTestGateway,
  inferenceClientOptions,
  mockProviderSignatures,
  model,
} from './inference-client-fixtures';

const secondModel = 'qwen-3.5';

describe('deployment verification and session reuse', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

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
});
