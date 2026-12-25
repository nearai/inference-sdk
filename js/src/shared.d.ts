// Shared by the browser and Node declarations, outside the package's public exports.

export type { GatewayAttestationHttpResponse } from './cloud-api/attestation';
export type { AttestationClientBase } from './compat/attestation-client';
export type { InferenceClientBase } from './client/inference-client';
export type {
  GatewayAttestationQuery,
  GatewayRequestOptions,
} from './types/cloud-api';
export type { GatewaySettings } from './types/deployment';
export type { InferenceConfigInput } from './types/client';
export type {
  VerifyDeployment,
  VerifyDeploymentOptions,
} from './types/deployment';
