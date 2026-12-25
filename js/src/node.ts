import { bindVerifyDeployment } from './session/deployment';
import {
  createGatewayTransport,
  type GatewayVerificationOptions,
} from './node/gateway';
import type * as standalone from './types/standalone';

export * from './public';

export {
  InferenceClient,
  type InferenceClientOptions,
} from './node/inference-client';
export {
  fetchGatewayAttestation,
  type FetchGatewayAttestationParams,
  type GatewayVerificationOptions,
} from './node/gateway';
export { createPinnedTlsFetch } from './node/https';

// Standalone deployment verification
export type VerifyDeploymentOptions =
  standalone.VerifyDeploymentOptions<GatewayVerificationOptions>;
export type VerifyDeployment =
  standalone.VerifyDeployment<VerifyDeploymentOptions>;
export const verifyDeployment: VerifyDeployment =
  /* @__PURE__ */ bindVerifyDeployment(createGatewayTransport);

export { AttestationClient } from './compat/node-attestation-client';
