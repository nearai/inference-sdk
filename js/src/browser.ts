import { bindVerifyDeployment } from './session/deployment';
import {
  createGatewayTransport,
  type GatewayVerificationOptions,
} from './browser/gateway';
import type * as standalone from './types/standalone';

export * from './public';

export {
  InferenceClient,
  type InferenceClientOptions,
} from './browser/inference-client';
export {
  fetchGatewayAttestation,
  type FetchGatewayAttestationParams,
  type GatewayVerificationOptions,
} from './browser/gateway';

// Standalone deployment verification
export type VerifyDeploymentOptions =
  standalone.VerifyDeploymentOptions<GatewayVerificationOptions>;
export type VerifyDeployment =
  standalone.VerifyDeployment<VerifyDeploymentOptions>;
export const verifyDeployment: VerifyDeployment =
  /* @__PURE__ */ bindVerifyDeployment(createGatewayTransport);

export { AttestationClient } from './compat/browser-attestation-client';
