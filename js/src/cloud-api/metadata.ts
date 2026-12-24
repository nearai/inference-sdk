import { decodeModelAttestationCapabilities } from '../boundaries/cloud-api';
import type { ModelAttestationCapabilities } from '../types/cloud-api';
import { ApiError } from '../utils/errors';
import { type CloudApiConnection, getCloudApiJson } from './connection';

export function validateModelPathSegment(model: string): void {
  // URL construction normalizes these IDs instead of keeping a model segment.
  if (model === '.' || model === '..') {
    throw new ApiError({
      code: 'api.invalid_input',
      details: {
        field: 'model',
        reason: 'unsupported_value',
        expected: 'a model ID other than "." or ".."',
        actual: model,
      },
    });
  }
}

export async function getModelAttestationCapabilities(
  cloud: CloudApiConnection,
  model: string,
): Promise<ModelAttestationCapabilities> {
  if (model === '') {
    throw new ApiError({
      code: 'api.invalid_input',
      details: { field: 'model', reason: 'missing_model' },
    });
  }
  validateModelPathSegment(model);
  const url = new URL(`model/${encodeURIComponent(model)}`, cloud.baseUrl);
  const response = await getCloudApiJson(cloud, {
    url,
    resource: 'model_metadata',
  });
  return decodeModelAttestationCapabilities(response);
}

/** Whether NEAR model attestation reports are expected for this catalog entry. */
export function supportsNearModelAttestation(
  capabilities: ModelAttestationCapabilities,
): boolean {
  return (
    capabilities.providerType === 'vllm' && capabilities.attestationSupported
  );
}
