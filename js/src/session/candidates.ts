import { runDeploymentPolicy } from '../attestation/deployment';
import { verifyModel } from '../attestation/model';
import { getModelAttestations } from '../cloud-api/attestation';
import type { CloudApiConnection } from '../cloud-api/connection';
import {
  getModelAttestationCapabilities,
  supportsNearModelAttestation,
} from '../cloud-api/metadata';
import { legacyDeployment } from '../compat/verifiers';
import type { DeploymentConfig } from '../inference/options';
import type { VerifiedModelAttestation } from '../types/verification';
import { VerificationError } from '../utils/errors';

function modelRequired() {
  return new VerificationError({ code: 'policy.model_attestation_required' });
}

export async function collectVerifiedModels(
  cloud: CloudApiConnection,
  model: string,
  config: DeploymentConfig,
  verified: VerifiedModelAttestation[],
) {
  const capabilities = await getModelAttestationCapabilities(cloud, model);
  const { policy, verifiers } = config.modelVerification ?? {};
  if (!supportsNearModelAttestation(capabilities)) {
    const needsPolicy =
      policy || config.legacyModelPolicy || legacyDeployment(verifiers);
    if (config.requireModel || needsPolicy) throw modelRequired();
    return;
  }

  const keyMode = config.modelKeyMode;
  const { attestations, clientBinding } = await getModelAttestations(cloud, {
    model,
    signingAlgo: config.signingAlgo,
    keyMode,
  });
  if (!attestations.length) throw modelRequired();

  // Standard reports must all pass. Ephemeral replicas can be used independently.
  let firstError: unknown;
  for (const attestation of attestations) {
    try {
      const report = await verifyModel(
        { attestation, clientBinding, policy, verifiers },
        config.defaultVerifiers,
      );
      const input = { model, deployment: report.deployment };
      if (config.legacyModelPolicy) {
        await runDeploymentPolicy(input, config.legacyModelPolicy);
      }
      await runDeploymentPolicy(input, policy?.deployment?.bind(policy));
      verified.push(report);
    } catch (error) {
      if (keyMode !== 'ephemeral') throw error;
      firstError ??= error;
    }
  }
  if (!verified.length) throw firstError;
}

type Candidate = VerifiedModelAttestation & { signingPublicKey: string };

export function selectCandidate(candidates: Candidate[], ephemeral: boolean) {
  const index =
    ephemeral && candidates.length > 1
      ? Math.floor(Math.random() * candidates.length)
      : 0;
  const selected = candidates[index];
  if (!selected)
    throw new VerificationError({ code: 'e2ee.model_public_key_required' });
  return {
    selected,
    ephemeral,
    modelKey: {
      keyMode: ephemeral ? ('ephemeral' as const) : ('standard' as const),
      signingAlgo: selected.signer.signingAlgo,
      publicKey: selected.signingPublicKey,
    },
    alternatives: ephemeral
      ? candidates.filter(
          (item) => item.signingPublicKey !== selected.signingPublicKey,
        )
      : [],
  };
}

export function routeFor(
  models: VerifiedModelAttestation[],
  config: DeploymentConfig,
) {
  if (!models.length) return undefined;
  const eligible = models.filter(
    (model): model is Candidate =>
      model.signer.signingAlgo === config.signingAlgo &&
      model.signingPublicKey !== undefined,
  );
  if (
    !eligible.length &&
    models.some((model) => model.signer.signingAlgo === config.signingAlgo)
  )
    return undefined;
  return selectCandidate(eligible, config.modelKeyMode === 'ephemeral');
}
