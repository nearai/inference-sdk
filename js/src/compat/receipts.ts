import { findModelAttestationsForSignature } from '../response/signers';
import type { FindModelAttestationsForSignatureParams } from '../types/cloud-api';
import type { VerifiedModelAttestation } from '../types/verification';

/** @deprecated Use `FindModelAttestationsForSignatureParams` for signer groups. */
export type FindModelAttestationForSignatureParams =
  FindModelAttestationsForSignatureParams;

/**
 * Return the first verified report matching the response signer.
 * @deprecated Use `findModelAttestationsForSignature` to retain the signer group.
 */
export function findModelAttestationForSignature(
  params: FindModelAttestationForSignatureParams,
): VerifiedModelAttestation {
  return findModelAttestationsForSignature(params)[0];
}
