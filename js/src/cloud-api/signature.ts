import { decodeCompletionSignature } from '../boundaries/cloud-api';
import { retryAfter } from '../transport/backoff';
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
  let retryHeaders: Headers | undefined;
  async function lookup() {
    retryHeaders = undefined;
    const response = await send(request);
    retryHeaders = response.headers;
    if (
      retryHeaders.get('x-should-retry') !== 'false' &&
      [404, 408, 429, 500, 502, 503, 504].includes(response.status)
    ) {
      void response.body?.cancel().catch(() => undefined);
      throw new ApiError({
        code: 'api.completion_signature_unavailable',
        details: {
          providerErrorCode: 'receipt_unavailable',
          providerMessage: 'Model receipt unavailable',
        },
      });
    }
    return { response };
  }

  return withRetries(
    2,
    request.signal,
    async () => {
      const { data } = await requestCloudApiJson(
        request,
        'completion_signature',
        0,
        lookup,
        limit,
      );
      return decodeCompletionSignature(data);
    },
    {
      failureDelay(error, attempt) {
        if (
          !(error instanceof ApiError) ||
          retryHeaders?.get('x-should-retry') === 'false'
        )
          return;
        const { code } = error.failure;
        if (
          code !== 'api.completion_signature_unavailable' &&
          code !== 'api.transport_failed'
        )
          return;
        const wait =
          (retryHeaders && retryAfter(retryHeaders)) ?? 50 * (attempt + 1);
        return wait <= 120_000 ? wait : undefined;
      },
    },
  );
}
