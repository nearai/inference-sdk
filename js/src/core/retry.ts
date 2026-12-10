import { ApiError, isApiError, isVerificationError } from '../utils/errors';

export function retryCount(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0)
    throw new RangeError('maxRetries must be a non-negative integer');
  return value;
}

const BACKOFF = -1;

function responseDelay(response: Response): number | undefined {
  const { status, headers } = response;
  const hint = headers.get('x-should-retry');
  if (
    status < 300 ||
    hint === 'false' ||
    (hint !== 'true' &&
      ![408, 409, 429].includes(status) &&
      !(status >= 500 && status < 600))
  )
    return;
  const ms = headers.get('retry-after-ms')?.trim();
  const raw = headers.get('retry-after')?.trim();
  let delay = ms ? Number(ms) : NaN;
  if (!(delay >= 0) && raw) {
    delay = Number(raw) * 1000;
    if (Number.isNaN(delay)) delay = Math.max(0, Date.parse(raw) - Date.now());
  }
  if (delay > 120_000) return;
  return delay >= 0 ? delay : BACKOFF;
}

const sendDelays = new WeakMap<object, number>();

export function relayStatusError(response: Response): ApiError {
  const error = new ApiError({
    code: 'api.http_status',
    details: { resource: 'ohttp', status: response.status },
    retryable: response.status === 429 || response.status >= 500,
  });
  const delay = responseDelay(response);
  if (delay !== undefined) sendDelays.set(error, delay);
  return error;
}

function isNetworkFailure(cause: unknown): boolean {
  if (!(cause instanceof Error)) return false;
  if (cause.name === 'TimeoutError') return true;
  if (cause.cause) return isNetworkFailure(cause.cause);
  if ('code' in cause)
    return [
      'ECONNREFUSED',
      'ECONNRESET',
      'ETIMEDOUT',
      'EPIPE',
      'ENOTFOUND',
      'EAI_AGAIN',
      'ENETUNREACH',
      'EHOSTUNREACH',
      'UND_ERR_SOCKET',
      'UND_ERR_CONNECT_TIMEOUT',
      'UND_ERR_HEADERS_TIMEOUT',
    ].includes(String(cause.code));
  // Browser fetch exposes network failures as an opaque TypeError.
  return (
    cause instanceof TypeError &&
    /^(fetch failed|failed to fetch|network request failed|load failed|NetworkError when attempting to fetch resource\.?)$/i.test(
      cause.message,
    )
  );
}

export async function dispatch(
  fetch: typeof globalThis.fetch,
  request: Request,
  resource: 'systemone' | 'completion',
): Promise<Response> {
  try {
    return await fetch(request);
  } catch (cause) {
    request.signal.throwIfAborted();
    if (isVerificationError(cause)) throw cause;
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
      sendDelays.set(error, BACKOFF);
    throw error;
  }
}

function wait(ms: number, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const abort = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort);
      resolve();
    }, ms);
    signal.addEventListener('abort', abort, { once: true });
  });
}

export async function retryInference<T extends { response: Response }>(
  maxRetries: number,
  signal: AbortSignal,
  send: () => Promise<T>,
): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted();
    let delay: number | undefined;
    try {
      const result = await send();
      if (attempt === maxRetries) return result;
      delay = responseDelay(result.response);
      if (delay === undefined) return result;
      void result.response.body?.cancel().catch(() => undefined);
    } catch (error) {
      delay = error instanceof Error ? sendDelays.get(error) : undefined;
      if (delay === undefined || attempt === maxRetries) throw error;
    }
    await wait(
      delay === BACKOFF
        ? 500 * 2 ** Math.min(attempt, 4) * (1 - Math.random() / 4)
        : delay,
      signal,
    );
  }
}
