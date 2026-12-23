import type { CloudApiConnection } from '../cloud-api/connection';
import type { SigningAlgo } from '../types/attestation-common';
import type { FetchedGatewayAttestation } from '../types/cloud-api';

export type GatewayTransport = {
  report(
    cloud: CloudApiConnection,
    signingAlgo: SigningAlgo,
  ): Promise<FetchedGatewayAttestation>;
  connect(fingerprint?: string): typeof globalThis.fetch;
};
