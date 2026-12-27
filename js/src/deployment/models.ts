import { runDeploymentPolicy } from '../attestation/deployment';
import { verifyModel } from '../attestation/model';
import { getModelAttestations } from '../cloud-api/attestation';
import type { CloudApiConnection } from '../cloud-api/connection';
import {
  getModelAttestationCapabilities,
  supportsNearModelAttestation,
} from '../cloud-api/metadata';
import type { VerifiedModelAttestation } from '../types/verification';
import { isPqAlgorithm } from '../utils/algorithms';
import { isVerificationError, VerificationError } from '../utils/errors';
import type { DeploymentConfig } from './options';

type ModelQuery = {
  model: string;
  cloud: CloudApiConnection;
  config: DeploymentConfig;
};

async function hasModelEvidence({ model, cloud, config }: ModelQuery) {
  if (isPqAlgorithm(config.signingAlgo))
    return config.modelKeyMode === 'ephemeral';
  const metadata = await getModelAttestationCapabilities(cloud, model);
  return supportsNearModelAttestation(metadata);
}

// Keep the accepted prefix available as partial evidence when a later report fails.
export async function verifyModels(
  query: ModelQuery,
  accepted: VerifiedModelAttestation[],
) {
  const { config, cloud, model } = query;
  if (!(await hasModelEvidence(query))) {
    if (config.requireModel)
      throw new VerificationError({
        code: 'policy.model_attestation_required',
      });
    return;
  }

  const { signingAlgo, modelKeyMode: keyMode } = config;
  const { attestations, clientBinding } = await getModelAttestations(cloud, {
    model,
    signingAlgo,
    keyMode,
  });
  if (!attestations.length)
    throw new VerificationError({ code: 'policy.model_attestation_required' });

  const { policy, verifiers } = config.modelVerification ?? {};
  let rejection: unknown;
  let collateralError: VerificationError | undefined;
  for (const attestation of attestations) {
    try {
      const report = await verifyModel(
        { attestation, clientBinding, policy, verifiers },
        config.defaultVerifiers,
      );
      const input = { model, deployment: report.deployment };
      if (config.legacyModelPolicy)
        await runDeploymentPolicy(input, config.legacyModelPolicy);
      await runDeploymentPolicy(input, policy?.deployment?.bind(policy));
      accepted.push(report);
    } catch (error) {
      // A process key belongs to one replica. Other replicas can still qualify.
      if (keyMode !== 'ephemeral') throw error;
      // Missing PQ collateral is a fallback, never a reason to hide a rejection.
      if (
        isPqAlgorithm(signingAlgo) &&
        isVerificationError(error) &&
        error.failure.code === 'quote.collateral_unavailable' &&
        error.retryable
      ) {
        collateralError ??= error;
      } else {
        rejection ??= error;
      }
    }
  }
  if (!accepted.length) throw rejection ?? collateralError;
}
