import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { type ComposeManagerAttestation, verifyModelAttestation } from '../src';
import { decodeModelAttestationReport } from '../src/boundaries/cloud-api';
import type { VerifiedTdxQuote } from '../src/types/verification';
import {
  appCompose,
  createModelAttestation,
  createModelQuote,
  nonce,
  sha256,
} from './fixtures';

const FIXTURE = JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/compose-manager/deployment.json'),
    'utf8',
  ),
);

function managerReport(): ComposeManagerAttestation {
  return {
    actions: FIXTURE.actions,
    actionsHash: FIXTURE.actions_hash,
    nonce,
    intelQuote: 'bb',
    eventLog: createModelAttestation().eventLog,
  };
}

function managerQuote(report: ComposeManagerAttestation): VerifiedTdxQuote {
  return createModelQuote({
    reportData: Buffer.concat([
      Buffer.from(report.actionsHash, 'hex'),
      Buffer.from(nonce, 'hex'),
    ]),
  });
}

describe('Compose Manager attestation', () => {
  test('authenticates the signed log regardless of wire key order', async () => {
    const report = managerReport();
    // Wire key order is not part of the canonical action hash.
    const actions = report.actions;
    const [attestation] = decodeModelAttestationReport({
      model_attestations: [
        {
          signing_algo: 'ecdsa',
          signing_address: createModelAttestation().signer.signingAddress,
          request_nonce: nonce,
          intel_quote: 'aa',
          event_log: createModelAttestation().eventLog,
          info: { tcb_info: { app_compose: appCompose } },
          compose_manager_attestation: {
            actions: actions.map((entry) =>
              Object.fromEntries(Object.entries(entry).reverse()),
            ),
            actions_hash: report.actionsHash,
            nonce,
            quote: report.intelQuote,
            event_log: report.eventLog,
          },
        },
      ],
    });
    const verified = await verifyModelAttestation({
      attestation,
      clientBinding: { nonce },
      verifiers: {
        cpu: {
          intel: async (quote) =>
            quote === 'bb' ? managerQuote(report) : createModelQuote(),
        },
        deployment: (deployment) => {
          expect(deployment.composeManager?.actions).toEqual(report.actions);
        },
      },
    });

    expect(verified.deploymentProvenance).toBe('verified');
    expect(verified.deployment.composeManager?.actions).toEqual(report.actions);
  });

  test.each([
    [
      'changed action',
      { actions: [{ ...managerReport().actions[0], file: 'other.yaml' }] },
      {},
      'binding.compose_manager_actions_mismatch',
    ],
    [
      'replayed nonce',
      { nonce: 'ff'.repeat(32) },
      {},
      'binding.nonce_mismatch',
    ],
    [
      'unbound action hash',
      {},
      { reportData: Buffer.from('00'.repeat(32) + nonce, 'hex') },
      'binding.compose_manager_actions_mismatch',
    ],
    [
      'different measured configuration',
      {},
      { mrConfigId: Buffer.from(`01${'00'.repeat(47)}`, 'hex') },
      'measurement.app_compose_mrconfigid_mismatch',
    ],
    ['debug manager', {}, { debugEnabled: true }, 'policy.debug_enabled'],
  ] satisfies [
    string,
    Partial<ComposeManagerAttestation>,
    Partial<VerifiedTdxQuote>,
    string,
  ][])(
    'rejects a %s before invoking deployment policy',
    async (_label, reportOverride, quoteOverride, code) => {
      const original = managerReport();
      const attestation = createModelAttestation({
        composeManagerAttestation: { ...original, ...reportOverride },
      });
      const deployment = jest.fn();
      await expect(
        verifyModelAttestation({
          attestation,
          clientBinding: { nonce },
          verifiers: {
            cpu: {
              intel: async (quote) =>
                quote === 'bb'
                  ? { ...managerQuote(original), ...quoteOverride }
                  : createModelQuote(),
            },
            deployment,
          },
        }),
      ).rejects.toMatchObject({ failure: { code } });
      expect(deployment).not.toHaveBeenCalled();
    },
  );

  test.each([
    [
      'numeric-looking',
      '[{"10":"ten","2":"two","action":"compose_up","timestamp":"1"}]',
    ],
    [
      'reserved JavaScript',
      '[{"__proto__":["value"],"action":"compose_up","constructor":"value","prototype":"value","timestamp":"1"}]',
    ],
  ])(
    'retains and hashes %s action keys in lexical order',
    async (_label, actionsJson) => {
      const report = {
        ...managerReport(),
        actions: JSON.parse(actionsJson),
        actionsHash: sha256(actionsJson).toString('hex'),
      };
      const [attestation] = decodeModelAttestationReport({
        model_attestations: [
          {
            signing_algo: 'ecdsa',
            signing_address: createModelAttestation().signer.signingAddress,
            request_nonce: nonce,
            intel_quote: 'aa',
            event_log: createModelAttestation().eventLog,
            info: { tcb_info: { app_compose: appCompose } },
            compose_manager_attestation: {
              actions: report.actions,
              actions_hash: report.actionsHash,
              nonce,
              quote: report.intelQuote,
              event_log: report.eventLog,
            },
          },
        ],
      });
      const verified = await verifyModelAttestation({
        attestation,
        clientBinding: { nonce },
        verifiers: {
          cpu: {
            intel: (quote) =>
              quote === 'bb' ? managerQuote(report) : createModelQuote(),
          },
        },
      });
      expect(verified.deployment.composeManager?.actions).toEqual(
        report.actions,
      );
    },
  );

  test('rejects malformed manager evidence at the API boundary', () => {
    const decode = () =>
      decodeModelAttestationReport({
        model_attestations: [
          {
            request_nonce: nonce,
            signing_algo: 'ecdsa',
            signing_address: createModelAttestation().signer.signingAddress,
            intel_quote: 'aa',
            event_log: [],
            info: { tcb_info: { app_compose: appCompose } },
            compose_manager_attestation: { actions: 'not an array' },
          },
        ],
      });
    expect(decode).toThrow(
      expect.objectContaining({
        name: 'ApiError',
        failure: expect.objectContaining({ code: 'api.invalid_response' }),
      }),
    );
  });
});
