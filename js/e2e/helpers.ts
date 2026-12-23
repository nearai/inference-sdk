import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { isApiError, type SigningIdentity } from '@nearai/inference-sdk';

type ReceiptMode = { id: string } & (
  | { signing_algo: 'ed25519'; ohttp: boolean }
  | { signing_algo: 'ecdsa'; ohttp: false }
);
export const cases: {
  golden_measurements: { base_url: string; model: string };
  chat: (ReceiptMode & {
    e2ee: boolean;
    version?: 3 | 4;
    model_key_mode?: 'ephemeral';
    verify_first: boolean;
  })[];
  receipts: ReceiptMode[];
  systemone: ('ed25519' | 'ecdsa')[];
} = JSON.parse(
  readFileSync(new URL('../../e2e/live-cases.json', import.meta.url), 'utf8'),
);

export function sameSigner(
  left: SigningIdentity,
  right: SigningIdentity,
): boolean {
  return (
    left.signingAlgo === right.signingAlgo &&
    left.signingAddress.toLowerCase().replace(/^0x/, '') ===
      right.signingAddress.toLowerCase().replace(/^0x/, '')
  );
}

export function requiredEnv(name: string): string {
  const value = process.env[name];
  assert.ok(value, `${name} is required for live E2E tests`);
  return value;
}

// Only poll for a pending provider signature. The SDK already retries HTTP failures.
export async function retryReceipt<T>(
  lookup: () => Promise<T>,
  waitOrSignal:
    | ((milliseconds: number) => Promise<unknown>)
    | AbortSignal = delay,
): Promise<T> {
  const signal = typeof waitOrSignal === 'function' ? undefined : waitOrSignal;
  const wait =
    typeof waitOrSignal === 'function'
      ? waitOrSignal
      : (ms: number) => delay(ms, undefined, { signal });
  for (const backoffMs of [500, 1_000, 2_000, 4_000]) {
    signal?.throwIfAborted();
    try {
      return await lookup();
    } catch (error) {
      if (
        !isApiError(error) ||
        error.failure.code !== 'api.completion_signature_unavailable'
      ) {
        throw error;
      }
    }
    await wait(backoffMs);
  }
  signal?.throwIfAborted();
  return lookup();
}

export function selectedModels(
  endpoint: 'chat' | 'systemone' | 'responses' | 'messages',
): {
  id: string;
  amd?: boolean;
  ephemeral?: boolean;
  provider: 'near' | 'chutes' | 'tinfoil' | 'external';
  endpoint: 'chat' | 'systemone' | 'responses' | 'messages';
}[] {
  const models = JSON.parse(requiredEnv('NEARAI_E2E_MODELS'));
  const selected = models.filter(
    (model: { endpoint: string }) => model.endpoint === endpoint,
  );
  assert.ok(selected.length, `Expected at least one ${endpoint} model`);
  return selected;
}
