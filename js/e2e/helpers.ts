import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { isApiError as isGenericApiError } from '../dist/index.js';
import type {
  CompletionSignatureKind,
  SigningAlgo,
  SigningIdentity,
} from '../dist/node.js';
import { createDefaultAmdCpuVerifier, isApiError } from '../dist/node.js';

type ReceiptMode = { id: string; amd?: boolean } & (
  | { signing_algo: 'ed25519'; ohttp: boolean }
  | { signing_algo: 'ecdsa'; ohttp: false }
);
type PostQuantumMode = {
  id: string;
  amd?: boolean;
  signing_algo: 'ml-dsa-65' | 'ml-dsa-87';
  ohttp: false;
  version: 4;
};

type EmbeddingMode = {
  id: string;
  signing_algo: SigningAlgo;
  e2ee: boolean;
  signature_kind: CompletionSignatureKind;
};

export const cases: {
  golden_measurements: { base_url: string; model: string };
  chat: ((ReceiptMode | PostQuantumMode) & {
    e2ee: boolean;
    version?: 3 | 4;
    model_key_mode?: 'ephemeral';
    verify_first: boolean;
  })[];
  amd_kds_url: string;
  receipts: ReceiptMode[];
  embeddings: EmbeddingMode[];
  pq_messages: Omit<PostQuantumMode, 'version'>[];
  systemone: ('ed25519' | 'ecdsa')[];
} = JSON.parse(
  readFileSync(new URL('../../e2e/live-cases.json', import.meta.url), 'utf8'),
);

export function modelTestName(id: string, amd?: boolean) {
  return amd ? `amd/${id}` : id;
}

export function modelVerification(amd?: boolean) {
  if (!amd) return undefined;
  const verifier = createDefaultAmdCpuVerifier({ kdsUrl: cases.amd_kds_url });
  return { verifiers: { cpu: { amd: verifier } } };
}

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

// Allow receipt propagation without repeating inference or retrying
// cryptographic failures. Each live test still has an overall deadline.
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
        !(isApiError(error) || isGenericApiError(error)) ||
        (!error.retryable &&
          error.failure.code !== 'api.completion_signature_unavailable')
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
  endpoint:
    | 'chat'
    | 'systemone'
    | 'responses'
    | 'messages'
    | 'embeddings'
    | 'images',
): {
  id: string;
  ephemeral?: boolean;
  pq?: boolean;
  provider: 'near' | 'chutes' | 'tinfoil' | 'external';
  amd?: boolean;
  endpoint:
    | 'chat'
    | 'systemone'
    | 'responses'
    | 'messages'
    | 'embeddings'
    | 'images';
}[] {
  const models = JSON.parse(requiredEnv('NEARAI_E2E_MODELS'));
  const selected = models.filter(
    (model: { endpoint: string }) => model.endpoint === endpoint,
  );
  assert.ok(selected.length, `Expected at least one ${endpoint} model`);
  return selected;
}
