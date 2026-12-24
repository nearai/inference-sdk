import { Buffer } from 'node:buffer';
import { verifyModelAttestation } from '../src';
import type { TdxBootMeasurements } from '../src/types/verification';
import {
  createModelAttestation,
  createModelQuote,
  createRuntimeEvent,
  nonce,
  replayRtmr3,
  sha256,
} from './fixtures';

const boot = {
  mrTd: Buffer.alloc(48, 1),
  rtMr0: Buffer.alloc(48, 2),
  rtMr1: Buffer.alloc(48, 3),
  rtMr2: Buffer.alloc(48, 4),
};

function verifyManager(
  model: TdxBootMeasurements | undefined,
  manager: TdxBootMeasurements | undefined,
  events: ReturnType<typeof createRuntimeEvent>[] = [],
) {
  const hash = sha256('[]');
  const eventLog = [...events, createRuntimeEvent('system-ready')];
  const managerQuote = createModelQuote({
    bootMeasurements: manager,
    reportData: Buffer.concat([hash, Buffer.from(nonce, 'hex')]),
    rtMr3: replayRtmr3(eventLog),
  });
  return verifyModelAttestation({
    attestation: createModelAttestation({
      composeManagerAttestation: {
        actions: [],
        actionsHash: hash.toString('hex'),
        nonce,
        intelQuote: 'bb',
        eventLog,
      },
    }),
    clientBinding: { nonce },
    verifiers: {
      cpu: {
        intel: (quote) =>
          quote === 'bb'
            ? managerQuote
            : createModelQuote({ bootMeasurements: model }),
      },
    },
  });
}

test('accepts matching model and manager boot measurements', async () => {
  const result = await verifyManager(boot, structuredClone(boot));
  expect(result.deployment.composeManager?.actions).toEqual([]);
});

test.each([
  ['missing model', undefined, boot],
  ['missing manager', boot, undefined],
  ...(['mrTd', 'rtMr0', 'rtMr1', 'rtMr2'] as const).map(
    (key) => [key, boot, { ...boot, [key]: Buffer.alloc(48) }] as const,
  ),
] as const)(
  'rejects inconsistent boot measurements (%s)',
  async (_, model, manager) => {
    await expect(verifyManager(model, manager)).rejects.toMatchObject({
      failure: { code: 'binding.compose_manager_boot_mismatch' },
    });
  },
);

test.each(['os-image-hash', 'app-id', 'mr-kms'])(
  'rejects %s present only in the manager',
  async (field) => {
    for (const payload of ['aa'.repeat(32), '']) {
      const event = createRuntimeEvent(field, payload);
      await expect(verifyManager(boot, boot, [event])).rejects.toMatchObject({
        failure: { code: 'binding.compose_manager_boot_mismatch' },
      });
    }
  },
);

test('checks the manager compose hash', async () => {
  const event = createRuntimeEvent('compose-hash', 'aa'.repeat(32));
  await expect(verifyManager(boot, boot, [event])).rejects.toMatchObject({
    failure: { code: 'measurement.app_compose_mrconfigid_mismatch' },
  });
});
