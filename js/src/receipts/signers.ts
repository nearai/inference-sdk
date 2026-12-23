import { validateApiSigningAddress } from '../boundaries/signing-address';
import type { FindModelAttestationsForSignatureParams } from '../types/cloud-api';
import type { VerifiedModelAttestation } from '../types/verification';
import { ApiError, invalidInput } from '../utils/errors';

/**
 * Return every verified report matching a provider_tee signature's signer.
 * Use `verifyModelResponse` to verify the response signature.
 */
export function findModelAttestationsForSignature({
  attestations,
  signature,
}: FindModelAttestationsForSignatureParams): readonly VerifiedModelAttestation[] {
  if (signature.kind !== 'provider_tee') {
    throw invalidInput({
      field: 'signature.kind',
      reason: 'unsupported_value',
      expected: 'provider_tee',
      actual: signature.kind,
    });
  }
  const { signer } = signature;
  const signerAddress = validateApiSigningAddress({
    signingAddress: signer.signingAddress,
    signingAlgo: signer.signingAlgo,
    field: 'signature.signer.signingAddress',
  });
  const matches: VerifiedModelAttestation[] = [];
  for (const [index, attestation] of attestations.entries()) {
    const candidateSigner = attestation.signer;
    if (
      candidateSigner.signingAlgo === signer.signingAlgo &&
      validateApiSigningAddress({
        signingAddress: candidateSigner.signingAddress,
        signingAlgo: candidateSigner.signingAlgo,
        field: `attestations[${index}].signer.signingAddress`,
      }).equals(signerAddress)
    ) {
      matches.push(attestation);
    }
  }

  if (matches.length === 0) {
    throw new ApiError({
      code: 'api.model_attestation_signer_not_found',
    });
  }
  return matches;
}
