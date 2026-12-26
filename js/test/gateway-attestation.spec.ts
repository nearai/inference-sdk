import { Buffer } from 'node:buffer';
import bootEvents from '../../test-fixtures/boot-events.json';
import type {
  GatewayAttestation,
  GatewayAttestationPolicy,
  GatewayVerificationPolicy,
} from '../src/browser';
import { verifyGatewayAttestation } from '../src/browser';
import {
  createGatewayTlsQuote,
  createModelAttestation,
  createModelQuote,
  nonce,
  tlsFingerprint,
} from './fixtures';

function createGatewayAttestation(
  overrides: Partial<GatewayAttestation> = {},
): GatewayAttestation {
  const quote = createGatewayTlsQuote();
  return {
    ...createModelAttestation(),
    reportedQuoteData: Buffer.from(quote.reportData).toString('hex'),
    ...overrides,
    spkiFingerprint: overrides.spkiFingerprint ?? tlsFingerprint,
  };
}

describe('gateway attestation verification', () => {
  test.each(bootEvents)('boot measurements: $name', async (entry) => {
    const quote = createGatewayTlsQuote({
      rtMr3: Buffer.from(entry.rtmr3, 'hex'),
    });
    const result = verifyGatewayAttestation({
      attestation: createGatewayAttestation({ eventLog: entry.events }),
      clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
      verifiers: { cpu: { intel: async () => quote } },
    });
    if (entry.duplicate) {
      await expect(result).rejects.toMatchObject({
        failure: {
          code: 'measurement.event_log_invalid',
          details: { reason: 'duplicate_boot_measurement' },
        },
      });
    } else {
      expect((await result).deployment.runtimeMeasurements).toMatchObject({
        appId: '11'.repeat(20),
        mrKms: '22'.repeat(32),
      });
    }
  });

  test('binds gateway evidence to the caller-observed peer SPKI', async () => {
    const attestation = createGatewayAttestation();
    const result = await verifyGatewayAttestation({
      attestation,
      clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
      verifiers: { cpu: { intel: async () => createGatewayTlsQuote() } },
    });

    expect(result).toMatchObject({
      tcbStatus: 'UpToDate',
      tlsBinding: { kind: 'attested', spkiFingerprint: tlsFingerprint },
      report: attestation,
    });
  });

  test('requires a peer observation for TLS-bound evidence', async () => {
    await expect(
      verifyGatewayAttestation({
        attestation: createGatewayAttestation(),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: async () => createGatewayTlsQuote() } },
      }),
    ).rejects.toMatchObject({
      failure: { code: 'binding.spki_fingerprint_required' },
    });
  });

  test('uses only the Intel verifier for a signer-and-nonce Gateway report', async () => {
    const quote = createModelQuote();
    const result = await verifyGatewayAttestation({
      attestation: {
        ...createModelAttestation(),
        reportedQuoteData: Buffer.from(quote.reportData).toString('hex'),
      },
      clientBinding: { nonce },
      verifiers: {
        cpu: {
          intel: () => quote,
          get amd(): never {
            throw new Error('Unexpected AMD verifier lookup');
          },
        },
      },
    });

    expect(result.tlsBinding).toEqual({ kind: 'none' });
  });

  test('rejects gateway evidence when the live TLS peer differs', async () => {
    await expect(
      verifyGatewayAttestation({
        attestation: createGatewayAttestation(),
        clientBinding: { nonce, spkiFingerprint: '44'.repeat(32) },
        verifiers: { cpu: { intel: async () => createGatewayTlsQuote() } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.spki_fingerprint_mismatch',
      },
    });
  });

  test.each([
    { actual: 'OutOfDate', accepted: ['UpToDate'] },
    { actual: 'UpToDate', accepted: [] },
  ] as const)(
    'checks $actual against the explicit Gateway TCB policy',
    async ({ actual, accepted }) => {
      const advisoryIds = ['example-advisory'];
      const quote = createGatewayTlsQuote({ tcbStatus: actual, advisoryIds });
      const policy: GatewayAttestationPolicy = {
        acceptedTcbStatuses: accepted,
      };
      await expect(
        verifyGatewayAttestation({
          attestation: createGatewayAttestation(),
          clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
          policy,
          verifiers: { cpu: { intel: () => quote } },
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'policy.tcb_status_not_allowed',
          details: { actual, accepted, advisoryIds },
        },
      });
    },
  );

  test('reports conflicting quote data before TLS and event replay', async () => {
    const quote = createGatewayTlsQuote();
    quote.reportData[63] ^= 1;
    await expect(
      verifyGatewayAttestation({
        attestation: createGatewayAttestation({ eventLog: '[' }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: () => quote } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.report_data_mismatch',
        details: { source: 'reportedQuoteData' },
      },
    });
  });

  test('bare Gateway verification rejects a deployment policy from client options', async () => {
    const policy: GatewayVerificationPolicy = {
      acceptedTcbStatuses: ['UpToDate'],
      deployment: jest.fn(),
    };
    const intel = jest.fn(() => createGatewayTlsQuote());
    await expect(
      verifyGatewayAttestation({
        attestation: createGatewayAttestation(),
        clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
        policy,
        verifiers: { cpu: { intel } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'input.invalid',
        details: { field: 'policy.deployment', reason: 'unsupported_policy' },
      },
    });
    expect(intel).not.toHaveBeenCalled();
    expect(policy.deployment).not.toHaveBeenCalled();
  });
});
