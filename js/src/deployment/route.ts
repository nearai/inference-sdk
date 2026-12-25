import type { ModelKey } from '../encryption/model-key';
import type { VerifiedModelAttestation } from '../types/verification';
import { isPqAlgorithm } from '../utils/algorithms';
import { VerificationError } from '../utils/errors';
import type { DeploymentConfig } from './options';

type Candidate = VerifiedModelAttestation & { signingPublicKey: string };
export type Route = {
  selected: Candidate;
  modelKey: ModelKey;
  alternatives: Candidate[];
  ephemeral: boolean;
};

function keyFor(
  { signer, signingPublicKey: publicKey, modelKeyId, report }: Candidate,
  ephemeral: boolean,
): ModelKey {
  const { signingAlgo } = signer;
  if (!isPqAlgorithm(signingAlgo))
    return {
      signingAlgo,
      publicKey,
      keyMode: ephemeral ? 'ephemeral' : 'standard',
    };
  if (!modelKeyId || !report.encryptionPublicKey)
    throw new VerificationError({ code: 'binding.model_public_key_mismatch' });
  return {
    signingAlgo,
    publicKey,
    modelKeyId,
    encryptionPublicKey: report.encryptionPublicKey,
    keyMode: 'ephemeral',
  };
}

function identity(report: Candidate) {
  return report.modelKeyId ?? report.signingPublicKey;
}

export function selectRoute(
  candidates: Candidate[],
  ephemeral: boolean,
): Route {
  const randomize = ephemeral && candidates.length > 1;
  const selected =
    candidates[randomize ? Math.floor(Math.random() * candidates.length) : 0];
  if (!selected)
    throw new VerificationError({ code: 'e2ee.model_public_key_required' });
  const alternatives = ephemeral
    ? candidates.filter((other) => identity(other) !== identity(selected))
    : [];
  return {
    selected,
    alternatives,
    ephemeral,
    modelKey: keyFor(selected, ephemeral),
  };
}

export function modelRoute(
  reports: VerifiedModelAttestation[],
  { signingAlgo, modelKeyMode }: DeploymentConfig,
) {
  if (!reports.length) return;
  const matching = reports.filter(
    (report) => report.signer.signingAlgo === signingAlgo,
  );
  if (!matching.length)
    throw new VerificationError({ code: 'e2ee.model_public_key_required' });
  const candidates = matching.filter(
    (report): report is Candidate => report.signingPublicKey !== undefined,
  );
  // An attested deployment without a routing key can still serve Messages.
  if (!candidates.length) return;
  return selectRoute(candidates, modelKeyMode === 'ephemeral');
}
