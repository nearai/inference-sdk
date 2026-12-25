import type { ClassicalSigningAlgo, PqSigningAlgo } from '../utils/algorithms';

/** Signing algorithms exposed by NEAR AI Cloud. */
export type SigningAlgo = ClassicalSigningAlgo | PqSigningAlgo;

/** Public identity of the key that signs a completion or attestation. */
export type SigningIdentity = {
  signingAlgo: SigningAlgo;
  signingAddress: string;
};

/** dstack event log as returned by the attestation endpoint. */
export type AttestationEventLog = string | readonly unknown[];

/** Shared raw evidence consumed by model and gateway verification. */
export type AttestationEvidence = {
  nonce: string;
  signer: SigningIdentity;
  intelQuote: string;
  eventLog: AttestationEventLog;
  appCompose: string;
  vmConfig?: string;
};
