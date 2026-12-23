import { Buffer } from 'node:buffer';
import fixture from '../../test-fixtures/compose-manager/deployment.json';
import { verifyModelAttestation } from '../src/browser';
import { decodeModelAttestationReport } from '../src/boundaries/cloud-api';
import type { VerifiedTdxQuote } from '../src/types/verification';
import {
  createModelAttestation,
  createModelQuote,
  createRuntimeEvent,
  nonce,
  replayRtmr3,
  sha256,
} from './fixtures';

function decodeModel(manager: Record<string, unknown>) {
  const model = createModelAttestation();
  const [attestation] = decodeModelAttestationReport({
    model_attestations: [
      {
        signing_algo: model.signer.signingAlgo,
        signing_address: model.signer.signingAddress,
        request_nonce: nonce,
        intel_quote: model.intelQuote,
        event_log: model.eventLog,
        info: { tcb_info: { app_compose: model.appCompose } },
        compose_manager_attestation: {
          actions: fixture.actions,
          actions_hash: fixture.actions_hash,
          nonce,
          quote: 'bb',
          event_log: model.eventLog,
          ...manager,
        },
      },
    ],
  });
  return attestation;
}

function cpuVerifier(
  actionsHash = fixture.actions_hash,
  overrides: Partial<VerifiedTdxQuote> = {},
  model: Partial<VerifiedTdxQuote> = {},
) {
  const manager = createModelQuote({
    reportData: Buffer.from(actionsHash + nonce, 'hex'),
    ...overrides,
  });
  return {
    intel: (quote: string) =>
      quote === 'bb' ? manager : createModelQuote(model),
    get amd(): never {
      throw new Error('Unexpected AMD verifier lookup');
    },
  };
}

const boot = {
  mrTd: Buffer.alloc(48, 1),
  rtMr0: Buffer.alloc(48, 2),
  rtMr1: Buffer.alloc(48, 3),
  rtMr2: Buffer.alloc(48, 4),
};

type BootEvidence = {
  bootMeasurements?: VerifiedTdxQuote['bootMeasurements'];
  events?: ReturnType<typeof createRuntimeEvent>[];
};

function verifyBoot(model: BootEvidence, manager: BootEvidence) {
  const ready = createRuntimeEvent('system-ready');
  const eventLog = [...(model.events ?? []), ready];
  const managerLog = [...(manager.events ?? []), ready];
  const cpu = cpuVerifier(
    fixture.actions_hash,
    {
      bootMeasurements: manager.bootMeasurements,
      rtMr3: replayRtmr3(managerLog),
    },
    { bootMeasurements: model.bootMeasurements, rtMr3: replayRtmr3(eventLog) },
  );
  return verifyModelAttestation({
    attestation: { ...decodeModel({ event_log: managerLog }), eventLog },
    clientBinding: { nonce },
    verifiers: { cpu },
  });
}

describe('Compose Manager attestation', () => {
  test('authenticates the signed log regardless of wire key order', async () => {
    const actions = structuredClone(fixture.actions).map((entry) =>
      Object.fromEntries(Object.entries(entry).reverse()),
    );
    const deployment = jest.fn();
    const attestation = decodeModel({ actions });
    const verified = await verifyModelAttestation({
      attestation,
      clientBinding: { nonce },
      verifiers: { deployment, cpu: cpuVerifier() },
    });

    expect(verified.deployment.composeManager?.actions).toEqual(
      fixture.actions,
    );
    expect(deployment).toHaveBeenCalledTimes(1);
    expect(deployment).toHaveBeenCalledWith(verified.deployment);
    const raw = attestation.composeManagerAttestation?.actions[0];
    if (!raw?.services) throw new Error('missing Manager services');
    raw.services[0] = 'changed';
    expect(verified.deployment.composeManager?.actions[0].services).toEqual([
      'model',
    ]);
  });

  test.each([
    [
      'changed action',
      {
        actions: [
          { ...fixture.actions[0], file: 'other.yaml' },
          ...fixture.actions.slice(1),
        ],
      },
      {},
      'binding.compose_manager_actions_mismatch',
    ],
    ['malformed nonce', { nonce: 'aa' }, {}, 'input.invalid'],
    ['malformed actions hash', { actions_hash: 'aa' }, {}, 'input.invalid'],
    [
      'replayed nonce',
      { nonce: 'ff'.repeat(32) },
      {},
      'binding.nonce_mismatch',
    ],
    [
      'invalid report data',
      { report_data: 'zz' },
      {},
      'binding.report_data_invalid',
    ],
    [
      'mismatched report data',
      { report_data: '00'.repeat(64) },
      {},
      'binding.report_data_mismatch',
    ],
    [
      'unbound action hash',
      {},
      { reportData: Buffer.from('00'.repeat(32) + nonce, 'hex') },
      'binding.compose_manager_actions_mismatch',
    ],
    [
      'unsupported MRCONFIGID version',
      {},
      { mrConfigId: createModelQuote().mrConfigId.fill(2, 0, 1) },
      'measurement.mrconfigid_invalid',
    ],
    [
      'different measured configuration',
      {},
      { mrConfigId: Buffer.from(`01${'00'.repeat(47)}`, 'hex') },
      'measurement.app_compose_mrconfigid_mismatch',
    ],
    [
      'bad event log before a conflicting MRCONFIGID',
      {},
      {
        mrConfigId: Buffer.from(`01${'00'.repeat(47)}`, 'hex'),
        rtMr3: Buffer.alloc(48, 0xff),
      },
      'measurement.rtmr3_mismatch',
    ],
    [
      'invalid event log digest',
      {},
      { rtMr3: Buffer.alloc(48) },
      'measurement.rtmr3_mismatch',
    ],
    ['debug manager', {}, { debugEnabled: true }, 'policy.debug_enabled'],
  ] satisfies [
    string,
    Record<string, unknown>,
    Partial<VerifiedTdxQuote>,
    string,
  ][])(
    'rejects a %s before invoking deployment policy',
    async (_label, manager, quoteOverride, code) => {
      const deployment = jest.fn();
      await expect(
        verifyModelAttestation({
          attestation: decodeModel(manager),
          clientBinding: { nonce },
          verifiers: {
            cpu: cpuVerifier(fixture.actions_hash, quoteOverride),
            deployment,
          },
        }),
      ).rejects.toMatchObject({ failure: { code } });
      expect(deployment).not.toHaveBeenCalled();
    },
  );

  test('matches TDX registers and boot fields regardless of hex spelling or instance ID', async () => {
    const events = (hex: string, instance: string) => [
      createRuntimeEvent('app-id', hex),
      createRuntimeEvent('mr-kms', hex),
      createRuntimeEvent('os-image-hash', hex),
      createRuntimeEvent('instance-id', instance),
    ];
    const result = await verifyBoot(
      { bootMeasurements: boot, events: events('0xAB', '01') },
      { bootMeasurements: structuredClone(boot), events: events('ab', '02') },
    );
    expect(result.deployment.composeManager?.runtimeMeasurements.appId).toBe(
      'ab',
    );
  });

  test.each([
    ['missing model registers', undefined, boot],
    ['missing manager registers', boot, undefined],
    [
      'truncated registers',
      { ...boot, mrTd: Buffer.alloc(47) },
      { ...boot, mrTd: Buffer.alloc(47) },
    ],
    ...(['mrTd', 'rtMr0', 'rtMr1', 'rtMr2'] as const).map(
      (key) => [key, boot, { ...boot, [key]: Buffer.alloc(48) }] as const,
    ),
  ] as const)(
    'rejects inconsistent TDX measurements (%s)',
    async (_, model, manager) => {
      await expect(
        verifyBoot({ bootMeasurements: model }, { bootMeasurements: manager }),
      ).rejects.toMatchObject({
        failure: { code: 'binding.compose_manager_boot_mismatch' },
      });
    },
  );

  test.each(['app-id', 'mr-kms', 'os-image-hash'])(
    'distinguishes missing, empty and conflicting %s',
    async (field) => {
      const evidence = (value: string) => ({
        events: [createRuntimeEvent(field, value)],
      });
      const mismatch = {
        failure: { code: 'binding.compose_manager_boot_mismatch' },
      };
      for (const value of ['', 'ab']) {
        await expect(verifyBoot({}, evidence(value))).rejects.toMatchObject(
          mismatch,
        );
        await expect(verifyBoot(evidence(value), {})).rejects.toMatchObject(
          mismatch,
        );
      }
      await expect(
        verifyBoot(evidence('ab'), evidence('cd')),
      ).rejects.toMatchObject(mismatch);
    },
  );

  test('checks the Manager boot compose hash against the model configuration', async () => {
    await expect(
      verifyBoot(
        {},
        { events: [createRuntimeEvent('compose-hash', 'aa'.repeat(32))] },
      ),
    ).rejects.toMatchObject({
      failure: { code: 'measurement.app_compose_mrconfigid_mismatch' },
    });
  });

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
      const actions = JSON.parse(actionsJson);
      const actionsHash = sha256(actionsJson).toString('hex');
      const verified = await verifyModelAttestation({
        attestation: decodeModel({ actions, actions_hash: actionsHash }),
        clientBinding: { nonce },
        verifiers: { cpu: cpuVerifier(actionsHash) },
      });
      expect(verified.deployment.composeManager?.actions).toEqual(actions);
    },
  );

  test('rejects malformed manager evidence at the API boundary', () => {
    expect(() => decodeModel({ actions: 'not an array' })).toThrow(
      expect.objectContaining({
        name: 'ApiError',
        failure: expect.objectContaining({ code: 'api.invalid_response' }),
      }),
    );
  });
});
