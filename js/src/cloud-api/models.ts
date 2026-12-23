import {
  decodeModelCatalog,
  decodeModelCatalogEntry,
  decodeModelList,
  decodeModelAttestationCapabilities,
} from '../boundaries/cloud-api';
import {
  type CloudApiConnection,
  getCloudApiJson,
  resolveCloudApiOptions,
} from './connection';
import type {
  ListModelsParams,
  ModelCatalog,
  ModelCatalogEntry,
  ModelCatalogParams,
  ModelCatalogQuery,
  ModelList,
  ModelAttestationCapabilities,
  RetrieveModelParams,
} from '../types/cloud-api';
import { ApiError } from '../utils/errors';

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

// Preflight reads the same endpoint over the verified transport and decodes
// only the fields used to decide whether a model report is required.
function getModelJson(cloud: CloudApiConnection, model: string) {
  if (model === '') {
    throw new ApiError({
      code: 'api.invalid_input',
      details: { field: 'model', reason: 'missing_model' },
    });
  }
  validateModelPathSegment(model);
  const url = new URL(`model/${encodeURIComponent(model)}`, cloud.baseUrl);
  return getCloudApiJson(cloud, { url, resource: 'model_metadata' });
}

export async function getModelAttestationCapabilities(
  cloud: CloudApiConnection,
  model: string,
): Promise<ModelAttestationCapabilities> {
  return decodeModelAttestationCapabilities(await getModelJson(cloud, model));
}

/** Whether NEAR model attestation reports are expected for this catalog entry. */
export function supportsNearModelAttestation(
  capabilities: ModelAttestationCapabilities,
): boolean {
  return (
    capabilities.providerType === 'vllm' && capabilities.attestationSupported
  );
}

async function getModels(cloud: CloudApiConnection): Promise<ModelList> {
  const url = new URL('models', cloud.baseUrl);
  return decodeModelList(
    await getCloudApiJson(cloud, { url, resource: 'model_metadata' }),
  );
}

async function getModelCatalog(
  cloud: CloudApiConnection,
  { limit, offset }: ModelCatalogQuery = {},
): Promise<ModelCatalog> {
  const url = new URL('model/list', cloud.baseUrl);
  if (limit !== undefined) url.searchParams.set('limit', String(limit));
  if (offset !== undefined) url.searchParams.set('offset', String(offset));
  return decodeModelCatalog(
    await getCloudApiJson(cloud, { url, resource: 'model_metadata' }),
  );
}

async function getModelCatalogEntry(
  cloud: CloudApiConnection,
  model: string,
): Promise<ModelCatalogEntry> {
  return decodeModelCatalogEntry(await getModelJson(cloud, model));
}

export function createModels(cloud: CloudApiConnection) {
  return {
    list: () => getModels(cloud),
    listCatalog: (query?: ModelCatalogQuery) => getModelCatalog(cloud, query),
    retrieve: (model: string) => getModelCatalogEntry(cloud, model),
  };
}

/** List models available through the Gateway. */
export async function listModels(
  options: ListModelsParams = {},
): Promise<ModelList> {
  return getModels(resolveCloudApiOptions(options));
}

/** Read a page of the model catalog, including pricing and capabilities. */
export async function listModelCatalog(
  options: ModelCatalogParams = {},
): Promise<ModelCatalog> {
  return getModelCatalog(resolveCloudApiOptions(options), options);
}

/** Look up a single catalog entry by its full model ID. */
export async function retrieveModel(
  options: RetrieveModelParams,
): Promise<ModelCatalogEntry> {
  return getModelCatalogEntry(resolveCloudApiOptions(options), options.model);
}
