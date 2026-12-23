import {
  createDefaultGoldenMeasurementsVerifier,
  InferenceClient,
  VerificationError,
} from '../src/browser';
import {
  createTestGateway,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';

const url = 'https://example.org/catalog.json';
afterEach(() => jest.restoreAllMocks());

test('does not start Golden verification until attestation succeeds', async () => {
  const gateway = createTestGateway();
  const proofError = new VerificationError({ code: 'policy.debug_enabled' });
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(gateway.fetch);
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    gatewayVerification: {
      verifiers: {
        cpu: {
          intel: () => {
            throw proofError;
          },
        },
      },
    },
    goldenMeasurements: true,
  });
  await expect(client.verifyDeployment(model)).rejects.toMatchObject({
    failure: proofError.failure,
  });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(gateway.state.gatewayAttestationRequests).toBe(1);
});

test('Golden rejects Gateway-only models when enabled with E2EE off', async () => {
  const gateway = createTestGateway({ attestationSupported: false });
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(gateway.fetch);
  const options = { ...inferenceClientOptions(gateway), e2ee: false };
  const disabled = new InferenceClient({
    ...options,
    goldenMeasurements: false,
  });
  const result = await disabled.verifyDeployment(model);
  expect(result.models).toHaveLength(0);
  expect(result.goldenMeasurements).toBeUndefined();

  const enabled = new InferenceClient({ ...options, goldenMeasurements: true });
  await expect(enabled.verifyDeployment(model)).rejects.toMatchObject({
    failure: { code: 'policy.model_attestation_required' },
  });
  await expect(
    enabled.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'test' }],
    }),
  ).rejects.toMatchObject({
    cause: { failure: { code: 'policy.model_attestation_required' } },
  });
  expect(gateway.state.modelAttestationRequests).toBe(0);
  expect(gateway.state.completionRequests).toBe(0);
  expect(fetch).toHaveBeenCalledTimes(6);
});

test('an invalid catalog signature never retries cached attestation', async () => {
  const gateway = createTestGateway();
  const catalog = jest.fn(async () => new Response('{}'));
  jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation((input, init) =>
      String(input).startsWith(url) ? catalog() : gateway.fetch(input, init),
    );
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    goldenMeasurements: createDefaultGoldenMeasurementsVerifier({ url }),
  });
  for (let i = 0; i < 2; i++) {
    await expect(client.verifyDeployment(model)).rejects.toMatchObject({
      failure: {
        code: 'policy.golden_measurements',
        details: { reason: 'signature' },
      },
    });
  }
  expect(gateway.state.gatewayAttestationRequests).toBe(1);
  expect(gateway.state.modelAttestationRequests).toBe(1);
  expect(catalog).toHaveBeenCalledTimes(4);
});
