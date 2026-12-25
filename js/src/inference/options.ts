import type { CloudApiConnection } from '../cloud-api/connection';
import type { SigningAlgo } from '../types/attestation-common';
import type { E2eeVersion } from '../types/e2ee';
import type { E2eeOptions } from '../types/inference';
import { isPqAlgorithm } from '../utils/algorithms';
import { invalidInput } from '../utils/errors';

export type Encryption = { version: E2eeVersion; keyMode?: 'ephemeral' };
export type InferenceConfig = {
  cloud: CloudApiConnection;
  signingAlgo?: SigningAlgo;
  encryption?: Encryption;
  ohttp: boolean;
};

export function resolveEncryption(
  { e2ee, e2eeVersion: version = 4, modelKeyMode }: E2eeOptions,
  signingAlgo?: SigningAlgo,
): Encryption | undefined {
  const pq = isPqAlgorithm(signingAlgo);
  if (pq && version !== 4)
    throw invalidInput({
      field: 'e2eeVersion',
      reason: 'unsupported_value',
      expected: 'v4 for ML-DSA',
    });
  if (version !== 3 && version !== 4)
    throw invalidInput({
      field: 'e2eeVersion',
      reason: 'unsupported_value',
      expected: '3 or 4',
      actual: String(version),
    });
  if (
    modelKeyMode !== undefined &&
    !(e2ee && version === 4 && modelKeyMode === 'ephemeral')
  )
    throw invalidInput({
      field: 'modelKeyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with model E2EE v4 through the Gateway',
    });
  if (!e2ee) return;
  return { version, keyMode: pq ? 'ephemeral' : modelKeyMode };
}
