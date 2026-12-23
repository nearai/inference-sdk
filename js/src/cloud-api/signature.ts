import { decodeCompletionSignature } from '../boundaries/cloud-api';
import type { CompletionSignature } from '../types/chat';
import type {
  CompletionSignatureQuery,
  FetchCompletionSignatureParams,
} from '../types/cloud-api';
import { invalidInput } from '../utils/errors';
import {
  type CloudApiConnection,
  getCloudApiJson,
  resolveCloudApiOptions,
} from './connection';

export async function getCompletionSignature(
  cloud: CloudApiConnection,
  { completionId, signingAlgo }: CompletionSignatureQuery,
): Promise<CompletionSignature> {
  if (!completionId || completionId === '.' || completionId === '..') {
    throw invalidInput({ field: 'completionId', reason: 'unsupported_value' });
  }
  const url = new URL(
    `signature/${encodeURIComponent(completionId)}`,
    cloud.baseUrl,
  );
  if (signingAlgo !== undefined) {
    url.searchParams.set('signing_algo', signingAlgo);
  }
  return decodeCompletionSignature(
    await getCloudApiJson(cloud, {
      url,
      resource: 'completion_signature',
    }),
  );
}

/** Look up the signature for a completed inference request. */
export async function fetchCompletionSignature(
  options: FetchCompletionSignatureParams,
): Promise<CompletionSignature> {
  return getCompletionSignature(resolveCloudApiOptions(options), options);
}
