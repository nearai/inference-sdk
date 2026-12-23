import { getGatewayAttestation } from '../cloud-api/attestation';
import { resolveCloudApiOptions } from '../cloud-api/connection';
import type { GatewayTransport } from '../session/transport';
import type {
  FetchedGatewayAttestation,
  GatewayAttestationQuery,
  GatewayRequestOptions,
} from '../types/cloud-api';
import type { GatewaySettings } from '../types/inference-client';
import { invalidInput } from '../utils/errors';

export type GatewayVerificationOptions = GatewaySettings & {
  /** Browser Fetch cannot read the Gateway TLS peer certificate. */
  readonly includeSpkiFingerprint?: false;
};

export type FetchGatewayAttestationParams = GatewayRequestOptions &
  GatewayAttestationQuery<false>;

/** Fetch a Gateway report and its nonce using standard Fetch. */
export async function fetchGatewayAttestation(
  options: FetchGatewayAttestationParams = {},
): Promise<FetchedGatewayAttestation> {
  return getGatewayAttestation(resolveCloudApiOptions(options), options);
}

export function createGatewayTransport(
  options?: GatewayVerificationOptions,
): GatewayTransport {
  // Never silently downgrade an explicit TLS binding request from a JS caller.
  if (options?.includeSpkiFingerprint) {
    throw invalidInput({
      field: 'gatewayVerification.includeSpkiFingerprint',
      reason: 'unsupported_value',
      expected: 'the Node entry point for Gateway TLS peer binding',
    });
  }
  return {
    report: (cloud, signingAlgo) =>
      getGatewayAttestation(cloud, { signingAlgo }),
    connect: () => globalThis.fetch.bind(globalThis),
  };
}
