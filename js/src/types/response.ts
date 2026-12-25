import type { CompletionSignature } from './chat';
import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from './verification';

/** A response signature verified against the model evidence used for the request. */
export type VerifiedModelCompletionResult = {
  readonly id: string;
  /** @deprecated Use `id` instead. */
  readonly completionId: string;
  readonly signatureKind: 'provider_tee';
  readonly signature: CompletionSignature;
  /** Verified reports sharing the request's selected signer. */
  readonly attestations: readonly VerifiedModelAttestation[];
  /**
   * Report used to select the request's model public key, retained for compatibility.
   * @deprecated Use `attestations` for all verified reports sharing the selected signer.
   */
  readonly attestation: VerifiedModelAttestation;
};

/** A response signature verified against the Gateway evidence used for the request. */
export type VerifiedGatewayCompletionResult = {
  readonly id: string;
  /** @deprecated Use `id` instead. */
  readonly completionId: string;
  readonly signatureKind: 'gateway';
  readonly signature: CompletionSignature;
  readonly attestation: VerifiedGatewayAttestation;
};

/** Successful byte-exact response verification. */
export type VerifiedCompletionResult =
  VerifiedModelCompletionResult | VerifiedGatewayCompletionResult;
