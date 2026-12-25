import * as browser from '../src/browser';
import * as node from '../src/node';
import { acceptReports, appCompose } from './fixtures';
import {
  baseUrl,
  chatRequest,
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  mockNodeGatewayAttestation,
  model,
} from './inference-client-fixtures';

afterEach(() => jest.restoreAllMocks());

test.each([
  { runtime: 'browser', sdk: browser },
  { runtime: 'Node', sdk: node },
])(
  '$runtime keeps AttestationClient independent of standalone requests',
  async ({ sdk, runtime }) => {
    const gateway = createTestGateway();
    const options = inferenceClientOptions(gateway);
    const { headers } = options;
    if (runtime === 'Node') mockNodeGatewayAttestation({ gateway });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const legacy = jest.spyOn(
      sdk.AttestationClient.prototype,
      'fetchGatewayAttestation',
    );
    await sdk.fetchGatewayAttestation({ baseUrl, headers });
    await sdk.verifyDeployment(model, {
      ...options,
      gatewayVerification: {
        ...options.gatewayVerification,
        includeSpkiFingerprint: false,
      },
    });
    expect(legacy).not.toHaveBeenCalled();

    const settings: browser.AttestationClientOptions = { baseUrl, headers };
    const client = new sdk.AttestationClient(settings);
    const report = await client.fetchGatewayAttestation();
    expect(legacy).toHaveBeenCalledTimes(1);
    expect(report.clientBinding.spkiFingerprint !== undefined).toBe(
      runtime === 'Node',
    );
    const metadata: browser.ModelMetadata =
      await client.fetchModelMetadata(model);
    expect(metadata.attestationSupported).toBe(true);
    expect(
      (await client.fetchModelAttestations({ model })).attestations,
    ).toHaveLength(1);
  },
);

test('standalone verification honors a deployment policy in reused client settings', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const options: browser.InferenceClientOptions = {
    ...inferenceClientOptions(gateway),
    deploymentPolicy: () => {
      throw new Error('unapproved deployment');
    },
  };
  await expect(browser.verifyDeployment(model, options)).rejects.toMatchObject({
    failure: { code: 'policy.deployment_rejected' },
  });
});

test('deprecated verify shares the deployment cache and forwards forceRefresh', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const client = new browser.InferenceClient(inferenceClientOptions(gateway));
  const first = await client.verifyDeployment(model);
  expect(await client.verify(model)).toEqual(first);
  expect(gateway.state.gatewayAttestationRequests).toBe(1);
  const refreshed = await client.verify(model, { forceRefresh: true });
  expect(await client.verifyDeployment(model)).toEqual(refreshed);
  expect(gateway.state.gatewayAttestationRequests).toBe(2);
  expect(gateway.state.modelAttestationRequests).toBe(2);
});

test.each(['provider_tee', 'gateway'] as const)(
  '%s receipts preserve the legacy ID and selected report',
  async (kind) => {
    const gateway = createTestGateway({
      includeSecondModelAttestation: true,
      sharedModelSigner: true,
    });
    const send = createSignatureFetch(gateway, kind);
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const response = await send(request);
      const url = new URL(request.url);
      if (
        url.pathname !== '/v1/attestation/report' ||
        !url.searchParams.has('model')
      )
        return response;

      // Both reports match the signer, but only the second has a usable key.
      const body = await response.json();
      delete body.model_attestations[0].signing_public_key;
      return Response.json(body);
    });
    const options = inferenceClientOptions(gateway);
    const client = new browser.InferenceClient({
      ...options,
      goldenMeasurements: acceptReports,
    });
    const { id } = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    const receipt = await client.verifyResponse(id);
    expect(receipt.signatureKind).toBe(kind);
    expect(receipt.completionId).toBe(id);
    const signature = await new browser.AttestationClient(
      options,
    ).fetchCompletionSignature({
      completionId: id,
      signingAlgo: 'ed25519',
    });
    expect(signature).toEqual(receipt.signature);
    if (receipt.signatureKind === 'provider_tee') {
      const { attestations, attestation } = receipt;
      expect(attestations).toHaveLength(2);
      expect(attestation).toEqual(attestations[1]);
      const params: browser.FindModelAttestationForSignatureParams = {
        attestations,
        signature,
      };
      const match = browser.findModelAttestationForSignature(params);
      expect(match).toEqual(attestations[0]);
    }
  },
);

test('supports a legacy model deployment verifier on its own', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const deployment = jest.fn();
  const client = new browser.InferenceClient({
    ...inferenceClientOptions(gateway),
    modelVerification: {
      verifiers: { cpu: { intel: gateway.tdxQuoteVerifier }, deployment },
    },
  });

  await client.fetch(
    `${baseUrl}chat/completions`,
    chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
  );

  expect(deployment).toHaveBeenCalledTimes(1);
  expect(deployment).toHaveBeenCalledWith({
    appCompose,
    runtimeMeasurements: expect.any(Object),
  });
  expect(gateway.state.completionRequests).toBe(1);
});

test('awaits legacy deployment callbacks before the new policy and Chat', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  const calls: string[] = [];
  const deployment = jest.fn(
    async ({ runtimeMeasurements }: browser.MeasuredDeployment) => {
      Object.assign(runtimeMeasurements, { appId: 'changed in verifier' });
      calls.push('verifier started');
      await Promise.resolve();
      calls.push('verifier finished');
    },
  );
  const deploymentPolicy = jest.fn(async () => {
    expect(calls).toEqual(['verifier started', 'verifier finished']);
    calls.push('policy started');
    await Promise.resolve();
    calls.push('policy finished');
    expect(gateway.state.completionRequests).toBe(0);
  });
  const policy = jest.fn(async () => {
    calls.push('new policy');
    expect(gateway.state.completionRequests).toBe(0);
  });
  const client = new browser.InferenceClient({
    ...inferenceClientOptions(gateway),
    modelVerification: {
      verifiers: { cpu: { intel: gateway.tdxQuoteVerifier }, deployment },
      policy: { deployment: policy },
    },
    deploymentPolicy,
  });

  await client.fetch(
    `${baseUrl}chat/completions`,
    chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
  );
  const expected = {
    model,
    deployment: { appCompose, runtimeMeasurements: {} },
  };
  expect(deploymentPolicy).toHaveBeenCalledWith(expected);
  expect(policy).toHaveBeenCalledWith(expected);
  expect(calls).toEqual([
    'verifier started',
    'verifier finished',
    'policy started',
    'policy finished',
    'new policy',
  ]);
  expect(gateway.state.completionRequests).toBe(1);
});

test.each(['verifier', 'policy'])(
  'honors a legacy model deployment %s rejection before running the new policy',
  async (rejectedHook) => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const cause = new Error('deployment is not approved');
    const deployment = jest.fn(async () => {
      if (rejectedHook === 'verifier') throw cause;
    });
    const deploymentPolicy = jest.fn(async () => {
      if (rejectedHook === 'policy') throw cause;
    });
    const policy = jest.fn();
    const client = new browser.InferenceClient({
      ...inferenceClientOptions(gateway),
      modelVerification: {
        policy: { deployment: policy },
        verifiers: { cpu: { intel: gateway.tdxQuoteVerifier }, deployment },
      },
      deploymentPolicy,
    });

    await expect(client.verifyDeployment(model)).rejects.toMatchObject({
      failure: { code: 'policy.deployment_rejected' },
      cause,
    });
    await expect(
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      ),
    ).rejects.toMatchObject({
      failure: { code: 'policy.deployment_rejected' },
      cause,
    });
    expect(deployment).toHaveBeenCalledTimes(2);
    expect(deploymentPolicy).toHaveBeenCalledTimes(
      rejectedHook === 'verifier' ? 0 : 2,
    );
    expect(policy).not.toHaveBeenCalled();
    expect(gateway.state.completionRequests).toBe(0);
  },
);

describe.each([
  { providerType: 'external', attestationSupported: false },
  { providerType: 'chutes', attestationSupported: true },
  { providerType: 'vllm', attestationSupported: false },
])('Gateway-only $providerType models', (metadata) => {
  test.each([
    { name: 'deployment policy', options: { deploymentPolicy: jest.fn() } },
    {
      name: 'deployment verifier',
      options: { modelVerification: { verifiers: { deployment: jest.fn() } } },
    },
  ])('legacy $name still requires model evidence', async ({ options }) => {
    const gateway = createTestGateway(metadata);
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new browser.InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: false,
      ...options,
    });
    await expect(
      client.fetch(`${baseUrl}chat/completions`, chatRequest({ messages: [] })),
    ).rejects.toMatchObject({
      failure: { code: 'policy.model_attestation_required' },
    });
    expect(gateway.state).toMatchObject({
      metadataModels: [model],
      modelAttestationRequests: 0,
      completionRequests: 0,
    });
  });
});
