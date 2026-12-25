import { ApiError, isApiError, isVerificationError } from '../utils/errors';
import { BACKOFF, SendError } from './retry';

export async function dispatch(
  fetch: typeof globalThis.fetch,
  request: Request,
  resource: 'systemone' | 'completion',
): Promise<Response> {
  try {
    return await fetch(request);
  } catch (cause) {
    if (isVerificationError(cause)) throw cause;
    request.signal.throwIfAborted();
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
      error.failure.details.reason === 'request'
    )
      throw new SendError(error.failure, BACKOFF, { cause: error.cause });
    throw error;
  }
}
