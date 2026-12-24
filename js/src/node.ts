import { bindVerifyDeployment } from './session/preflight';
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
export type PreflightOptions =
  standalone.PreflightOptions<GatewayVerificationOptions>;
export type VerifyDeployment = standalone.VerifyDeployment<PreflightOptions>;
export const verifyDeployment: VerifyDeployment =
  /* @__PURE__ */ bindVerifyDeployment(createGatewayTransport);

export { AttestationClient } from './compat/node-attestation-client';
