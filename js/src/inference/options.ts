import type { DefaultVerifiers } from '../attestation/verifiers';
import { resolveCloudApiOptions } from '../cloud-api/connection';
import { legacyModelPolicy } from '../compat/verifiers';
import { createDefaultGoldenMeasurementsVerifier } from '../golden';
import type {
  E2eeOptions,
  InferenceConfigInput,
} from '../types/inference-client';
import { invalidInput } from '../utils/errors';

export type InferenceConfig = ReturnType<typeof resolveOptions>;

function cacheDuration(field: string, value = 3_600_000) {
  if (!Number.isFinite(value) || value < 0) {
    throw invalidInput({
      field,
      reason: 'unsupported_value',
      expected: 'a finite non-negative duration in milliseconds',
    });
  }
  return value;
}

export function resolveE2ee({
  e2ee,
  e2eeVersion = 4,
  modelKeyMode,
}: E2eeOptions) {
  if (e2eeVersion !== 3 && e2eeVersion !== 4) {
    throw invalidInput({
      field: 'e2eeVersion',
      reason: 'unsupported_value',
      expected: '3 or 4',
      actual: String(e2eeVersion),
    });
  }
  if (
    modelKeyMode !== undefined &&
    !(modelKeyMode === 'ephemeral' && e2ee && e2eeVersion === 4)
  ) {
    throw invalidInput({
      field: 'modelKeyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with model E2EE v4 through the Gateway',
    });
  }
  return e2ee ? { version: e2eeVersion, keyMode: modelKeyMode } : undefined;
}

export function resolveOptions(options: InferenceConfigInput) {
  const { goldenMeasurements, baseUrl, apiKey, headers, maxRetries } = options;
  const signingAlgo = options.signingAlgo ?? 'ed25519';
  if (options.ohttp && signingAlgo !== 'ed25519') {
    throw invalidInput({
      field: 'signingAlgo',
      reason: 'unsupported_value',
      expected: 'ed25519 when OHTTP is enabled',
      actual: signingAlgo,
    });
  }
  const e2ee = resolveE2ee(options);
  const golden =
    goldenMeasurements === true
      ? createDefaultGoldenMeasurementsVerifier()
      : goldenMeasurements || undefined;
  const defaultVerifiers: DefaultVerifiers = {};
  return {
    cloud: resolveCloudApiOptions({ baseUrl, apiKey, headers, maxRetries }),
    signingAlgo,
    sessionTtl: cacheDuration(
      'attestationCacheTimeToLiveMs',
      options.attestationCacheTimeToLiveMs,
    ),
    receiptTtl: cacheDuration(
      'responseCacheTimeToLiveMs',
      options.responseCacheTimeToLiveMs,
    ),
    e2ee,
    ohttp: options.ohttp ?? false,
    defaultVerifiers,
    gatewayVerification: options.gatewayVerification,
    modelVerification: options.modelVerification,
    legacyModelPolicy: legacyModelPolicy(options),
    golden,
    requireModel: Boolean(e2ee || golden),
  };
}
