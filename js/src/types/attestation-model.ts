import type { AttestationEvidence } from './attestation-common';
import type { ComposeManagerAttestation } from './compose-manager';

/** Raw model-serving TEE evidence returned by NEAR AI Cloud. */
export type ModelAttestation = AttestationEvidence & {
  dstackAttestation?: string;
  modelName?: string;
  keyMode?: string;
  /** Quote-bound model public key used by the selected E2EE protocol, when provided. */
  signingPublicKey?: string;
  encryptionPublicKey?: string;
  nvidiaPayload?: string;
  reportedQuoteData?: string;
  composeManagerAttestation?: ComposeManagerAttestation;
};

/** Construct an unverified model report from a dstack envelope. */
export function modelAttestationFromDstack(
  report: Omit<ModelAttestation, 'intelQuote' | 'eventLog'> & {
    dstackAttestation: string;
  },
): ModelAttestation {
  return { ...report, intelQuote: '', eventLog: [] };
}
