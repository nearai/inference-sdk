import {
  ApiError,
  type ApiFailure,
  type SdkErrorOptions,
} from '../utils/errors';
import { backoff, isNetworkFailure, retryAfter, wait } from './backoff';

export function retryCount(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0)
    throw new RangeError('maxRetries must be a non-negative integer');
  return value;
}

export const BACKOFF = -1;

export function shouldRetryResponse(
  { status, headers }: Response,
  extraStatuses: readonly number[] = [],
) {
  if (status < 300) return false;
  const hint = headers.get('x-should-retry');
  if (hint === 'false') return false;
  if (hint === 'true') return true;
  return (
    [408, 409, 429].includes(status) ||
    (status >= 500 && status < 600) ||
    extraStatuses.includes(status)
  );
}

export function responseDelay(
  response: Response,
  extraStatuses?: readonly number[],
): number | undefined {
  if (!shouldRetryResponse(response, extraStatuses)) return;
  const delay = retryAfter(response.headers) ?? BACKOFF;
  return delay > 120_000 ? undefined : delay;
}

// Only failures during the actual send can authorize another inference attempt.
export class SendError extends ApiError {
  constructor(
    failure: ApiFailure,
    readonly delay: number | undefined,
    options?: SdkErrorOptions,
  ) {
    super(failure, options);
  }
}

function getRetryDelay(error: unknown) {
  if (!(error instanceof SendError)) return;
  if (
    error.failure.code === 'api.transport_failed' &&
    !isNetworkFailure(error.cause)
  )
    return;
  return error.delay;
}

export type RequestResult = { response: Response; retryable?: boolean };
type RequestAttempt<T> = (attempt: number) => Promise<T>;
type RequestRetryOptions = {
  failureDelay?: typeof getRetryDelay;
  extraStatuses?: readonly number[];
};

export function retryRequest<T extends RequestResult>(
  maxRetries: number,
  signal: AbortSignal,
  send: RequestAttempt<T>,
  { failureDelay = getRetryDelay, extraStatuses }: RequestRetryOptions = {},
): Promise<T> {
  return withRetries(maxRetries, signal, send, {
    failureDelay,
    resultDelay({ response, retryable }) {
      if (retryable === false) return;
      const delay = responseDelay(response, extraStatuses);
      if (delay !== undefined)
        void response.body?.cancel().catch(() => undefined);
      return delay;
    },
  });
}

type RetryPolicy<T> = {
  failureDelay: (error: unknown, attempt: number) => number | undefined;
  resultDelay?: (result: T) => number | undefined;
};

// Each operation owns its attempts. Only its policy can authorize another send.
export async function withRetries<T>(
  maxRetries: number,
  signal: AbortSignal,
  send: RequestAttempt<T>,
  { failureDelay, resultDelay }: RetryPolicy<T>,
): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted();
    let delay: number | undefined;
    try {
      const result = await send(attempt);
      if (attempt === maxRetries) return result;
      delay = resultDelay?.(result);
      if (delay === undefined) return result;
    } catch (error) {
      if (attempt === maxRetries || signal.aborted) throw error;
      delay = failureDelay(error, attempt);
      if (delay === undefined) throw error;
    }
    await wait(delay === BACKOFF ? backoff(attempt) : delay, signal);
  }
}
