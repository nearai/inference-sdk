import * as v from 'valibot';
import { decodeCompletionSignature } from '../boundaries/cloud-api';
import { PendingModelSignatureSchema } from '../schemas';

import { withRetries } from '../transport/retry';
import type { CompletionSignature } from '../types/chat';
import type {
  CompletionSignatureQuery,
  FetchCompletionSignatureParams,
} from '../types/cloud-api';
import { ApiError, invalidInput } from '../utils/errors';
import {
  type CloudApiConnection,
  createCloudApiRequest,
  getCloudApiJson,
  metadataLimit,
  requestCloudApiJson,
  resolveCloudApiOptions,
} from './connection';

export async function getCompletionSignature(
  cloud: CloudApiConnection,
  { completionId, signingAlgo }: CompletionSignatureQuery,
  encryptedPq = false,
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
  if (!encryptedPq)
    return decodeCompletionSignature(
      await getCloudApiJson(cloud, {
        url,
        resource: 'completion_signature',
        limit: metadataLimit(signingAlgo),
      }),
    );
  return getModelSignature(cloud, url, metadataLimit(signingAlgo));
}

/** Look up the signature for a completed inference request. */
export async function fetchCompletionSignature(
  options: FetchCompletionSignatureParams,
): Promise<CompletionSignature> {
  return getCompletionSignature(resolveCloudApiOptions(options), options);
}

// A model may publish its receipt just after returning the encrypted response.
async function getModelSignature(
  cloud: CloudApiConnection,
  url: URL,
  limit?: number,
) {
  const request = createCloudApiRequest(cloud.request, { url });
  const send = cloud.fetch ?? globalThis.fetch;
  let retryUnavailable = false;
  return withRetries(
    2,
    request.signal,
    async () => {
      const {
        data,
        result: { response },
      } = await requestCloudApiJson(
        request,
        'completion_signature',
        0,
        async () => ({ response: await send(request) }),
        limit,
      );
      retryUnavailable = response.headers.get('x-should-retry') !== 'false';
      if (v.is(PendingModelSignatureSchema, data))
        throw new ApiError({
          code: 'api.completion_signature_unavailable',
          details: {
            providerErrorCode: 'receipt_unavailable',
            providerMessage: 'Model receipt unavailable',
          },
        });
      return decodeCompletionSignature(data);
    },
    {
      failureDelay(error, attempt) {
        if (!(error instanceof ApiError)) return;
        const { failure } = error;
        if (failure.code === 'api.completion_signature_unavailable') {
          if (!retryUnavailable) return;
        } else {
          if (!error.retryable) return;
          if (
            failure.code === 'api.http_status' &&
            ![404, 408, 429, 500, 502, 503, 504].includes(
              failure.details.status,
            )
          )
            return;
        }
        return 50 * (attempt + 1);
      },
    },
  );
}
