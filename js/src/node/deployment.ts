import { getGatewayAttestation as getGatewayReport } from '../cloud-api/attestation';
import {
  type CloudApiConnection,
  resolveCloudApiOptions,
} from '../cloud-api/connection';
import type { GatewayTransport } from '../deployment/gateway';
import { bindVerifyDeployment } from '../deployment/verify';
import type {
  FetchedGatewayAttestation,
  GatewayAttestationQuery,
  GatewayRequestOptions,
} from '../types/cloud-api';
import type * as deployment from '../types/deployment';
import { VerificationError } from '../utils/errors';
import { createPinnedTlsFetch, requestGatewayAttestation } from './https';

export type GatewayVerificationOptions = deployment.GatewaySettings & {
  /**
   * Request and verify the Gateway TLS SPKI fingerprint. Defaults to `true`.
   * Set this to `false` when using an aggregator or proxy.
   */
  readonly includeSpkiFingerprint?: boolean;
};

export type FetchGatewayAttestationParams = GatewayRequestOptions &
  GatewayAttestationQuery<boolean>;

function getGatewayAttestation(
  cloud: CloudApiConnection,
  {
    signingAlgo,
    includeSpkiFingerprint = true,
  }: GatewayAttestationQuery<boolean>,
) {
  return getGatewayReport(
    cloud,
    { signingAlgo, includeSpkiFingerprint },
    requestGatewayAttestation,
  );
}

/** Fetch a Gateway report and capture its TLS peer by default. */
export async function fetchGatewayAttestation(
  options: FetchGatewayAttestationParams = {},
): Promise<FetchedGatewayAttestation> {
  return getGatewayAttestation(resolveCloudApiOptions(options), options);
}

type PinnedFetchFactory = (fingerprint: string) => typeof globalThis.fetch;

export function createGatewayTransport(
  options?: GatewayVerificationOptions,
  pin: PinnedFetchFactory = createPinnedTlsFetch,
): GatewayTransport {
  const includeSpkiFingerprint = options?.includeSpkiFingerprint ?? true;
  return {
    report: (cloud, signingAlgo) =>
      getGatewayAttestation(cloud, { signingAlgo, includeSpkiFingerprint }),
    connect(fingerprint) {
      if (!includeSpkiFingerprint) return globalThis.fetch.bind(globalThis);
      if (fingerprint === undefined) {
        throw new VerificationError({
          code: 'binding.spki_fingerprint_required',
        });
      }
      return pin(fingerprint);
    },
  };
}

export type VerifyDeploymentOptions =
  deployment.VerifyDeploymentOptions<GatewayVerificationOptions>;
export type VerifyDeployment =
  deployment.VerifyDeployment<VerifyDeploymentOptions>;
export const verifyDeployment: VerifyDeployment =
  /* @__PURE__ */ bindVerifyDeployment(createGatewayTransport);
