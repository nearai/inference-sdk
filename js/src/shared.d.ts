// Shared by the browser and Node declarations, outside the package's public exports.

export type { GatewayAttestationHttpResponse } from './cloud-api/attestation';
export type { AttestationClientBase } from './compat/attestation-client';
export type { InferenceClientBase } from './inference-client';
export type {
  GatewayAttestationQuery,
  GatewayRequestOptions,
} from './types/cloud-api';
export type {
  GatewaySettings,
  InferenceConfigInput,
} from './types/inference-client';
export type {
  VerifyDeployment,
  VerifyDeploymentOptions,
} from './types/standalone';
