import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import {
  type CompletionSignatureKind,
  isApiError,
  type SigningAlgo,
  type SigningIdentity,
} from '@nearai/inference-sdk';

type ReceiptMode = { id: string } & (
  | { signing_algo: 'ed25519'; ohttp: boolean }
  | { signing_algo: 'ecdsa'; ohttp: false }
);
type PqReceiptMode = {
  id: string;
  signing_algo: 'ml-dsa-65' | 'ml-dsa-87';
  ohttp: false;
};
type EmbeddingMode = {
  id: string;
  signing_algo: SigningAlgo;
  e2ee: boolean;
  signature_kind: CompletionSignatureKind;
};

export const cases: {
  golden_measurements: { base_url: string; model: string };
  chat: ((ReceiptMode | PqReceiptMode) & {
    e2ee: boolean;
    version?: 3 | 4;
    model_key_mode?: 'ephemeral';
    verify_first: boolean;
  })[];
  receipts: ReceiptMode[];
  embeddings: EmbeddingMode[];
  pq_messages: PqReceiptMode[];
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

type ReceiptLookup<T> = () => Promise<T>;
type RetryDelay = (milliseconds: number) => Promise<unknown>;

// Only poll for a pending provider signature. The SDK already retries HTTP failures.
export async function retryReceipt<T>(
  lookup: ReceiptLookup<T>,
  waitOrSignal: RetryDelay | AbortSignal = delay,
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

type Endpoint =
  'chat' | 'systemone' | 'responses' | 'messages' | 'embeddings' | 'images';

type SelectedModel = {
  id: string;
  amd?: boolean;
  ephemeral?: boolean;
  pq?: boolean;
  provider: 'near' | 'chutes' | 'tinfoil' | 'external';
  endpoint: Endpoint;
};

export function selectedModels(endpoint: Endpoint): SelectedModel[] {
  const models: SelectedModel[] = JSON.parse(requiredEnv('NEARAI_E2E_MODELS'));
  const selected = models.filter((model) => model.endpoint === endpoint);
  assert.ok(selected.length, `Expected at least one ${endpoint} model`);
  return selected;
}
