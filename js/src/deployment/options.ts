import type { DefaultVerifiers } from '../attestation/verifiers';
import { validateModelKeyMode } from '../cloud-api/attestation';
import {
  type CloudApiConnection,
  resolveCloudApiOptions,
} from '../cloud-api/connection';
import { legacyDeployment, legacyModelPolicy } from '../compat/verifiers';
import {
  createDefaultGoldenMeasurementsVerifier,
  type GoldenMeasurementsVerifier,
} from '../golden';
import type { SigningAlgo } from '../types/attestation-common';
import type {
  DeploymentPolicy,
  DeploymentSettings,
  GatewaySettings,
  ModelVerificationOptions,
} from '../types/deployment';
import { isPqAlgorithm } from '../utils/algorithms';
import { invalidInput, VerificationError } from '../utils/errors';

export type DeploymentConfig = {
  cloud: CloudApiConnection;
  signingAlgo: SigningAlgo;
  ohttp: boolean;
  modelKeyMode?: 'ephemeral';
  requireModel: boolean;
  gatewayVerification?: GatewaySettings;
  modelVerification?: ModelVerificationOptions;
  legacyModelPolicy?: DeploymentPolicy;
  golden?: GoldenMeasurementsVerifier;
  defaultVerifiers: DefaultVerifiers;
};

export function resolveDeployment(
  options: DeploymentSettings,
): DeploymentConfig {
  const {
    baseUrl,
    apiKey,
    headers,
    maxRetries,
    modelKeyMode,
    gatewayVerification,
    modelVerification,
    goldenMeasurements,
  } = options;
  validateModelKeyMode(modelKeyMode, 'modelKeyMode');
  const signingAlgo = options.signingAlgo ?? 'ed25519';
  if (options.ohttp && signingAlgo !== 'ed25519') {
    throw invalidInput({
      field: 'signingAlgo',
      reason: 'unsupported_value',
      expected: 'ed25519 when OHTTP is enabled',
      actual: signingAlgo,
    });
  }
  const legacyPolicy = legacyModelPolicy(options);
  const requireModel = Boolean(
    modelKeyMode ||
      goldenMeasurements ||
      modelVerification?.policy ||
      legacyPolicy ||
      legacyDeployment(modelVerification?.verifiers),
  );
  if (isPqAlgorithm(signingAlgo) && !modelKeyMode && requireModel)
    throw new VerificationError({ code: 'policy.model_attestation_required' });
  return {
    cloud: resolveCloudApiOptions({ baseUrl, apiKey, headers, maxRetries }),
    signingAlgo,
    ohttp: options.ohttp ?? false,
    gatewayVerification,
    modelVerification,
    modelKeyMode,
    requireModel,
    golden:
      goldenMeasurements === true
        ? createDefaultGoldenMeasurementsVerifier()
        : goldenMeasurements || undefined,
    legacyModelPolicy: legacyPolicy,
    defaultVerifiers: {},
  };
}
