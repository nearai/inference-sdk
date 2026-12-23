import { requestGatewayAttestation } from '../node/https';
import type { GatewayAttestationQuery } from '../types/cloud-api';
import { AttestationClientBase } from './attestation-client';

/** @deprecated Use fetchGatewayAttestation, fetchModelAttestations and fetchCompletionSignature. */
export class AttestationClient extends AttestationClientBase {
  async fetchGatewayAttestation({
    signingAlgo,
    includeSpkiFingerprint = true,
  }: GatewayAttestationQuery<boolean> = {}) {
    return this.fetchGatewayAttestationWithOptions({
      signingAlgo,
      includeSpkiFingerprint,
    });
  }

  protected override requestGatewayAttestation(
    request: Request,
    capturePeerSpkiFingerprint: boolean,
  ) {
    return requestGatewayAttestation(request, capturePeerSpkiFingerprint);
  }
}
