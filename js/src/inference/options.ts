import { isPqAlgorithm } from '../algorithms';
import type { DefaultVerifiers } from '../attestation/verifiers';
import { validateModelKeyMode } from '../cloud-api/attestation';
import { resolveCloudApiOptions } from '../cloud-api/connection';
import { legacyModelPolicy } from '../compat/verifiers';
import { createDefaultGoldenMeasurementsVerifier } from '../golden';
import type { SigningAlgo } from '../types/attestation-common';
import type {
  DeploymentSettings,
  E2eeOptions,
  InferenceConfigInput,
} from '../types/inference-client';
import { invalidInput } from '../utils/errors';

export type DeploymentConfig = ReturnType<typeof resolveDeployment> & {
  sessionTtl?: number;
};

export type InferenceConfig = ReturnType<typeof resolveClientOptions>;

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

export function resolveE2ee(
  { e2ee, e2eeVersion = 4, modelKeyMode }: E2eeOptions,
  signingAlgo?: SigningAlgo,
) {
  if (isPqAlgorithm(signingAlgo)) {
    if (e2eeVersion !== 4)
      throw invalidInput({
        field: 'e2eeVersion',
        reason: 'unsupported_value',
        expected: 'v4 for ML-DSA',
      });
    if (e2ee) modelKeyMode = 'ephemeral';
  }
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

export function resolveDeployment(options: DeploymentSettings) {
  const { goldenMeasurements, baseUrl, apiKey, headers, maxRetries } = options;
  validateModelKeyMode(options.modelKeyMode, 'modelKeyMode');
  const signingAlgo = options.signingAlgo ?? 'ed25519';
  if (options.ohttp && signingAlgo !== 'ed25519') {
    throw invalidInput({
      field: 'signingAlgo',
      reason: 'unsupported_value',
      expected: 'ed25519 when OHTTP is enabled',
      actual: signingAlgo,
    });
  }
  const golden =
    goldenMeasurements === true
      ? createDefaultGoldenMeasurementsVerifier()
      : goldenMeasurements || undefined;
  const defaultVerifiers: DefaultVerifiers = {};
  return {
    cloud: resolveCloudApiOptions({ baseUrl, apiKey, headers, maxRetries }),
    signingAlgo,
    ohttp: options.ohttp ?? false,
    modelKeyMode: options.modelKeyMode,
    defaultVerifiers,
    gatewayVerification: options.gatewayVerification,
    modelVerification: options.modelVerification,
    legacyModelPolicy: legacyModelPolicy(options),
    golden,
    requireModel: Boolean(options.modelKeyMode || golden),
  };
}

export function resolveClientOptions(options: InferenceConfigInput) {
  const e2ee = resolveE2ee(options, options.signingAlgo);
  const deployment = resolveDeployment({
    ...options,
    modelKeyMode: e2ee?.keyMode,
  });
  return {
    ...deployment,
    sessionTtl: cacheDuration(
      'attestationCacheTimeToLiveMs',
      options.attestationCacheTimeToLiveMs,
    ),
    receiptTtl: cacheDuration(
      'responseCacheTimeToLiveMs',
      options.responseCacheTimeToLiveMs,
    ),
    e2ee,
    requireModel: deployment.requireModel || Boolean(e2ee),
  };
}
