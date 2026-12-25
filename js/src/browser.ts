export * from './public';

export {
  InferenceClient,
  type InferenceClientOptions,
} from './browser/inference-client';
export {
  fetchGatewayAttestation,
  type FetchGatewayAttestationParams,
  type GatewayVerificationOptions,
  verifyDeployment,
  type VerifyDeployment,
  type VerifyDeploymentOptions,
} from './browser/deployment';

export { AttestationClient } from './compat/browser-attestation-client';
