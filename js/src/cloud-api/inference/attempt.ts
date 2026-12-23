import { isNetworkFailure } from '../../transport/backoff';
import { BACKOFF, SendError } from '../../transport/retry';
import { ApiError, isApiError, isVerificationError } from '../../utils/errors';

export class ProviderTimeoutError extends Error {}

export async function dispatch(
  fetch: typeof globalThis.fetch,
  request: Request,
  resource: 'systemone' | 'completion',
  deadline?: AbortSignal,
): Promise<Response> {
  // Rebuilding or encrypting a Request may create intermediate follower signals.
  // Attach the provider's current deadline directly to the actual send.
  const wire = deadline ? new Request(request, { signal: deadline }) : request;
  try {
    return await fetch(wire);
  } catch (cause) {
    if (isVerificationError(cause)) throw cause;
    if (wire.signal.aborted) {
      if (!deadline) throw wire.signal.reason;
      throw new ProviderTimeoutError('Inference request timed out', {
        cause: wire.signal.reason,
      });
    }
    const error = isApiError(cause)
      ? cause
      : new ApiError(
          {
            code: 'api.transport_failed',
            details: { resource, reason: 'request' },
            retryable: resource === 'completion',
          },
          { cause },
        );
    if (
      error.failure.code === 'api.transport_failed' &&
      error.failure.details.reason === 'request' &&
      isNetworkFailure(error.cause)
    )
      throw new SendError(error.failure, BACKOFF, { cause: error.cause });
    throw error;
  }
}
