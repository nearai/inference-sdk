import { Buffer } from 'node:buffer';
import invalidUrls from '../../test-fixtures/invalid-verifier-urls.json';
import {
  createDefaultAmdCpuVerifier,
  createDefaultIntelCpuVerifier,
  createDefaultNvidiaGpuVerifier,
  createGpuEvidenceVerifier,
  createTdxQuoteVerifier,
  type GpuEvidenceVerifier,
  InferenceClient,
  type TdxQuoteVerifier,
  VerificationError,
  verifyGatewayAttestation,
  verifyModelAttestation,
} from '../src/browser';
import {
  appCompose,
  createGatewayTlsQuote,
  createModelAttestation,
  createModelQuote,
  nonce,
  tlsFingerprint,
} from './fixtures';
import {
  createTestGateway,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';

afterEach(() => jest.restoreAllMocks());

test('legacy verifier factories validate the configured endpoints', async () => {
  const url = 'https://proxy.example/#fragment';
  const intel = createTdxQuoteVerifier({ pccsUrl: url });
  const nvidia = createGpuEvidenceVerifier({ jwksUrl: url });
  await expect(intel('')).rejects.toMatchObject({
    failure: { code: 'input.invalid', details: { field: 'pccsUrl' } },
  });
  await expect(nvidia('')).rejects.toMatchObject({
    failure: { code: 'input.invalid', details: { field: 'jwksUrl' } },
  });
});

test('client preserves the receiver and order of legacy verifier methods', async () => {
  const gateway = createTestGateway({ includeGpuEvidence: true });
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  class Verifiers {
    calls: string[] = [];
    tdxQuote(quote: string) {
      this.calls.push('quote');
      return gateway.tdxQuoteVerifier(quote);
    }
    gpuEvidence() {
      this.calls.push('gpu');
    }
    deployment() {
      this.calls.push('deployment');
    }
  }
  const verifiers = new Verifiers();
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    modelVerification: { verifiers, policy: { gpuEvidence: 'required' } },
  });
  const { models } = await client.verifyDeployment(model);
  expect(models[0].gpuEvidence).toBe('verified');
  expect(verifiers.calls).toEqual(['quote', 'deployment', 'gpu']);
});

test('Gateway falls back to tdxQuote when cpu.intel is unset', async () => {
  const quote = createModelQuote();
  const result = await verifyGatewayAttestation({
    attestation: {
      ...createModelAttestation(),
      reportedQuoteData: Buffer.from(quote.reportData).toString('hex'),
    },
    clientBinding: { nonce },
    verifiers: { cpu: {}, tdxQuote: () => quote },
  });
  expect(result.tlsBinding).toEqual({ kind: 'none' });
});

test.each([
  [false, false],
  [true, false],
  [false, true],
  [true, true],
])(
  'resolves CPU and GPU callbacks independently (intel=%s, nvidia=%s)',
  async (intel, nvidia) => {
    const quote: TdxQuoteVerifier = () => createModelQuote();
    const payload: GpuEvidenceVerifier = () => undefined;
    const tdxQuote = jest.fn(quote);
    const gpuEvidence = jest.fn(payload);
    const cpu = jest.fn(quote);
    const gpu = jest.fn(payload);
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        nvidiaPayload: JSON.stringify({ nonce }),
      }),
      clientBinding: { nonce },
      policy: { gpuEvidence: 'required' },
      verifiers: {
        tdxQuote,
        gpuEvidence,
        cpu: intel ? { intel: cpu } : undefined,
        gpu: nvidia ? { nvidia: gpu } : undefined,
      },
    });
    expect(result.gpuEvidence).toBe('verified');
    expect(cpu).toHaveBeenCalledTimes(intel ? 1 : 0);
    expect(tdxQuote).toHaveBeenCalledTimes(intel ? 0 : 1);
    expect(gpu).toHaveBeenCalledTimes(nvidia ? 1 : 0);
    expect(gpuEvidence).toHaveBeenCalledTimes(nvidia ? 0 : 1);
  },
);

test('client keeps Gateway and model verifier receivers and skips inactive hardware', async () => {
  const gateway = createTestGateway();
  jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
  class Cpu {
    #verify = gateway.tdxQuoteVerifier;

    intel(quote: string) {
      return this.#verify(quote);
    }

    get amd(): never {
      throw new Error('AMD not configured');
    }
  }

  class Verifiers {
    cpu = new Cpu();
    deployments = 0;

    deployment() {
      this.deployments++;
    }

    get gpu(): never {
      throw new Error('GPU not configured');
    }

    get tdxQuote(): never {
      throw new Error('Legacy verifier should be inactive');
    }
  }

  const gatewayChecks = new Verifiers();
  const modelChecks = new Verifiers();
  const gatewayPolicy = jest.fn(() => {
    expect(gatewayChecks.deployments).toBe(1);
  });
  const client = new InferenceClient({
    ...inferenceClientOptions(gateway),
    gatewayVerification: {
      verifiers: gatewayChecks,
      policy: { deployment: gatewayPolicy },
    },
    modelVerification: { verifiers: modelChecks },
  });
  const { models } = await client.verifyDeployment(model);
  expect(models[0].gpuEvidence).toBe('not_provided');
  expect(gatewayChecks.deployments).toBe(1);
  expect(gatewayPolicy).toHaveBeenCalledTimes(1);
  expect(modelChecks.deployments).toBe(1);
});

test('bare Gateway and model verification retain the legacy deployment callback', async () => {
  const quote = createGatewayTlsQuote();
  const gatewayCheck = jest.fn();
  const modelCheck = jest.fn();
  const gateway = await verifyGatewayAttestation({
    attestation: {
      ...createModelAttestation(),
      reportedQuoteData: Buffer.from(quote.reportData).toString('hex'),
      spkiFingerprint: tlsFingerprint,
    },
    clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
    verifiers: { cpu: { intel: () => quote }, deployment: gatewayCheck },
  });
  const model = await verifyModelAttestation({
    attestation: createModelAttestation(),
    clientBinding: { nonce },
    verifiers: {
      cpu: { intel: () => createModelQuote() },
      deployment: modelCheck,
    },
  });
  expect(gateway.deployment).toEqual({ appCompose, runtimeMeasurements: {} });
  expect(gatewayCheck).toHaveBeenCalledWith(gateway.deployment);
  expect(modelCheck).toHaveBeenCalledWith(model.deployment);
});

test.each([
  ['CPU', 'quote.verification_failed'],
  ['deployment', 'policy.deployment_rejected'],
] as const)(
  'skips GPU verification when %s verification fails with a legacy deployment verifier',
  async (stage, code) => {
    const nvidia = jest.fn();
    const deployment = jest.fn(() => {
      throw new Error('Deployment rejected');
    });
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: {
            intel() {
              if (stage === 'CPU') throw new Error('Quote rejected');
              return createModelQuote();
            },
          },
          deployment,
          gpu: { nvidia },
        },
      }),
    ).rejects.toMatchObject({ failure: { code } });
    expect(deployment).toHaveBeenCalledTimes(stage === 'CPU' ? 0 : 1);
    expect(nvidia).not.toHaveBeenCalled();
  },
);

test.each([
  new Error('verifier implementation detail'),
  new VerificationError({ code: 'policy.debug_enabled' }),
])('preserves a deployment rejection as the cause: %s', async (cause) => {
  await expect(
    verifyModelAttestation({
      attestation: createModelAttestation(),
      clientBinding: { nonce },
      verifiers: {
        cpu: { intel: () => createModelQuote() },
        deployment: async () => {
          throw cause;
        },
      },
    }),
  ).rejects.toMatchObject({
    failure: { code: 'policy.deployment_rejected' },
    cause,
  });
});

test.each(invalidUrls)(
  'rejects invalid vendor URL %s before parsing evidence',
  async (url) => {
    const invalid = (field: string) => ({
      failure: {
        code: 'input.invalid',
        details: { field, reason: 'invalid_url' },
      },
    });
    const intel = createDefaultIntelCpuVerifier({ pccsUrl: url });
    const amd = createDefaultAmdCpuVerifier({ kdsUrl: url });
    await expect(intel('')).rejects.toMatchObject(invalid('pccsUrl'));
    await expect(
      amd({ report: new Uint8Array(), certChain: [] }),
    ).rejects.toMatchObject(invalid('kdsUrl'));
    for (const field of ['nrasUrl', 'jwksUrl']) {
      const verify = createDefaultNvidiaGpuVerifier({ [field]: url });
      await expect(verify('')).rejects.toMatchObject(invalid(field));
    }
  },
);
