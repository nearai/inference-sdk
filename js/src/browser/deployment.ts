import { getGatewayAttestation } from '../cloud-api/attestation';
import { resolveCloudApiOptions } from '../cloud-api/connection';
import type { GatewayTransport } from '../deployment/gateway';
import { bindVerifyDeployment } from '../deployment/verify';
import type {
  FetchedGatewayAttestation,
  GatewayAttestationQuery,
  GatewayRequestOptions,
} from '../types/cloud-api';
import type * as deployment from '../types/deployment';
import { invalidInput } from '../utils/errors';

export type GatewayVerificationOptions = deployment.GatewaySettings & {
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

export type VerifyDeploymentOptions =
  deployment.VerifyDeploymentOptions<GatewayVerificationOptions>;
export type VerifyDeployment =
  deployment.VerifyDeployment<VerifyDeploymentOptions>;
export const verifyDeployment: VerifyDeployment =
  /* @__PURE__ */ bindVerifyDeployment(createGatewayTransport);
