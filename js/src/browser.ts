import { bindVerifyDeployment } from './session/preflight';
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
export type PreflightOptions =
  standalone.PreflightOptions<GatewayVerificationOptions>;
export type VerifyDeployment = standalone.VerifyDeployment<PreflightOptions>;
export const verifyDeployment: VerifyDeployment =
  /* @__PURE__ */ bindVerifyDeployment(createGatewayTransport);

export { AttestationClient } from './compat/browser-attestation-client';
