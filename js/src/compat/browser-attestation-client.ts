import type { GatewayAttestationQuery } from '../types/cloud-api';
import { AttestationClientBase } from './attestation-client';

/** @deprecated Use fetchGatewayAttestation, fetchModelAttestations and fetchCompletionSignature. */
export class AttestationClient extends AttestationClientBase {
  async fetchGatewayAttestation({
    signingAlgo,
    includeSpkiFingerprint = false,
  }: GatewayAttestationQuery<false> = {}) {
    return this.fetchGatewayAttestationWithOptions({
      signingAlgo,
      includeSpkiFingerprint,
    });
  }
}
