import { Buffer } from 'node:buffer';
import bootEvents from '../../test-fixtures/boot-events.json';
import { verifyGatewayAttestation } from '../src';
import type { GatewayAttestation, MeasuredDeployment } from '../src';
import {
  appCompose,
  createGatewayTlsQuote,
  createModelQuote,
  createModelAttestation,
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
      deploymentProvenance: 'not_checked',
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

  test('uses signer-and-nonce binding when the report has no TLS fingerprint', async () => {
    const quote = createModelQuote();
    const result = await verifyGatewayAttestation({
      attestation: {
        ...createModelAttestation(),
        reportedQuoteData: Buffer.from(quote.reportData).toString('hex'),
      },
      clientBinding: { nonce },
      verifiers: { cpu: { intel: async () => quote } },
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

  test('rejects gateway report data that contradicts the verified quote', async () => {
    await expect(
      verifyGatewayAttestation({
        attestation: createGatewayAttestation({
          reportedQuoteData: 'ff'.repeat(64),
        }),
        clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
        verifiers: { cpu: { intel: async () => createGatewayTlsQuote() } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.report_data_mismatch',
        details: { source: 'reportedQuoteData' },
      },
    });
  });

  test('applies an explicit Gateway TCB policy', async () => {
    await expect(
      verifyGatewayAttestation({
        attestation: createGatewayAttestation(),
        clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
        policy: { acceptedTcbStatuses: ['OutOfDate'] },
        verifiers: { cpu: { intel: async () => createGatewayTlsQuote() } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'policy.tcb_status_not_allowed',
        details: { actual: 'UpToDate', accepted: ['OutOfDate'] },
      },
    });
  });

  test('passes gateway measurements to a deployment verifier', async () => {
    const verifiedDeployments: MeasuredDeployment[] = [];
    const result = await verifyGatewayAttestation({
      attestation: createGatewayAttestation(),
      clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
      verifiers: {
        cpu: { intel: async () => createGatewayTlsQuote() },
        deployment: async (deployment) => {
          verifiedDeployments.push(deployment);
        },
      },
    });

    expect(verifiedDeployments).toEqual([
      { appCompose, runtimeMeasurements: {} },
    ]);
    expect(result.deploymentProvenance).toBe('verified');
  });
});
