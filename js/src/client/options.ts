import {
  type DeploymentConfig,
  resolveDeployment,
} from '../deployment/options';
import { type Encryption, resolveEncryption } from '../inference/options';
import type { InferenceConfigInput } from '../types/client';
import { invalidInput } from '../utils/errors';

export type ClientConfig = DeploymentConfig & {
  encryption?: Encryption;
  sessionTtl: number;
  receiptTtl: number;
};

function cacheDuration(field: string, value = 3_600_000) {
  if (!Number.isFinite(value) || value < 0)
    throw invalidInput({
      field,
      reason: 'unsupported_value',
      expected: 'a finite non-negative duration in milliseconds',
    });
  return value;
}

export function resolveClientOptions(
  options: InferenceConfigInput,
): ClientConfig {
  const encryption = resolveEncryption(options, options.signingAlgo);
  const deployment = resolveDeployment({
    ...options,
    modelKeyMode: encryption?.keyMode,
  });
  return {
    ...deployment,
    encryption,
    requireModel: deployment.requireModel || Boolean(encryption),
    sessionTtl: cacheDuration(
      'attestationCacheTimeToLiveMs',
      options.attestationCacheTimeToLiveMs,
    ),
    receiptTtl: cacheDuration(
      'responseCacheTimeToLiveMs',
      options.responseCacheTimeToLiveMs,
    ),
  };
}
