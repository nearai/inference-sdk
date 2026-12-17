import { ApiError, isApiError, isVerificationError } from '../utils/errors';

export function retryCount(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0)
    throw new RangeError('maxRetries must be a non-negative integer');
  return value;
}

const BACKOFF = -1;

export function responseDelay(
  response: Response,
  missingDelayMs = BACKOFF,
): number | undefined {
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
  return retryAfter(headers, missingDelayMs);
}

function retryAfter(
  headers: Headers,
  missingDelayMs = BACKOFF,
): number | undefined {
  const ms = headers.get('retry-after-ms')?.trim();
  const raw = headers.get('retry-after')?.trim();
  if (!ms && !raw) return missingDelayMs;
  let delay = ms ? Number(ms) : NaN;
  if (!(delay >= 0) && raw) {
    delay = Number(raw) * 1000;
    if (Number.isNaN(delay)) delay = Math.max(0, Date.parse(raw) - Date.now());
  }
  if (delay > 120_000) return;
  return delay >= 0 ? delay : BACKOFF;
}

function backoff(attempt: number): number {
  return 500 * 2 ** Math.min(attempt, 4) * (1 - Math.random() / 4);
}

export const VERIFICATION_TIMEOUT_MS = 30_000;

export async function fetchVerification(
  url: string,
  signal: AbortSignal,
  body?: string,
): Promise<Response> {
  const deadline = performance.now() + VERIFICATION_TIMEOUT_MS;
  const init: RequestInit =
    body === undefined
      ? { signal }
      : {
          signal,
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
        };
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted();
    let delay: number;
    try {
      const response = await fetch(url, init);
      const { status } = response;
      if (
        attempt === 2 ||
        !(status === 408 || status === 429 || (status >= 500 && status < 600))
      )
        return response;
      const after = retryAfter(response.headers);
      if (after === undefined) return response;
      delay = after === BACKOFF ? backoff(attempt) : after;
      if (performance.now() + delay >= deadline) return response;
      void response.body?.cancel().catch(() => undefined);
    } catch (cause) {
      if (attempt === 2 || !isNetworkFailure(cause)) throw cause;
      delay = backoff(attempt);
      if (performance.now() + delay >= deadline) throw cause;
    }
    await wait(delay, signal);
  }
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

/** The original serialized request is reused across single-attempt provider calls. */
export class NativeAttempt {
  private snapshot?: Promise<{ request: Request; body: ArrayBuffer }>;
  private cacheGeneration?: number;
  signal?: AbortSignal;
  delay?: number;
  canRetry = false;

  constructor(private readonly caller?: AbortSignal | null) {}

  generation(current: number): number {
    this.cacheGeneration ??= current;
    return this.cacheGeneration;
  }

  abortError(signal: AbortSignal): unknown {
    if (this.caller?.aborted) return signal.reason;
    this.delay = BACKOFF;
    return new Error('Inference request timed out', { cause: signal.reason });
  }

  observeResponse(response: Response): void {
    this.delay = responseDelay(response);
    if (this.canRetry && this.delay !== undefined) {
      // A retryable status is sufficient; the provider needn't read a stalled error body.
      void response.body?.cancel().catch(() => undefined);
      throw new Error(`Retryable inference response (${response.status})`);
    }
  }

  async fetch(
    request: Request,
    signal: AbortSignal,
    send: (request: Request) => Promise<Response>,
  ): Promise<Response> {
    this.signal = signal;
    this.snapshot ??= request.arrayBuffer().then((body) => ({ request, body }));
    const snapshot = await this.snapshot;
    const wire = new Request(snapshot.request, {
      body: snapshot.body,
      signal,
    });
    try {
      const response = await send(wire);
      this.observeResponse(response);
      return response;
    } catch (error) {
      if (error instanceof Error) this.delay ??= sendDelays.get(error);
      throw error;
    }
  }
}

/** Restart the provider's single-attempt timer only when the verified transport allows replay. */
export async function nativeResponse<
  T extends { asResponse(): Promise<Response> },
>(
  maxRetries: number,
  signal: AbortSignal | null | undefined,
  create: (attempt?: NativeAttempt) => T,
) {
  const attempt = maxRetries ? new NativeAttempt(signal) : undefined;
  return retryInference(
    maxRetries,
    signal ?? new AbortController().signal,
    async (index) => {
      if (attempt) {
        attempt.canRetry = index < maxRetries;
        attempt.delay = undefined;
      }
      const call = create(attempt);
      return { response: await call.asResponse(), call };
    },
    () => (signal?.aborted ? undefined : attempt?.delay),
  );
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
  attempt?: NativeAttempt,
): Promise<Response> {
  // Rebuilding or encrypting a Request may create intermediate follower signals.
  // Attach the provider's current deadline directly to the actual send.
  const wire = attempt?.signal
    ? new Request(request, { signal: attempt.signal })
    : request;
  try {
    return await fetch(wire);
  } catch (cause) {
    if (isVerificationError(cause)) throw cause;
    if (wire.signal.aborted)
      throw attempt ? attempt.abortError(wire.signal) : wire.signal.reason;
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

export function wait(ms: number, signal: AbortSignal): Promise<void> {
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
  send: (attempt: number) => Promise<T>,
  failureDelay: (error: unknown) => number | undefined = (error) =>
    error instanceof Error ? sendDelays.get(error) : undefined,
): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted();
    let delay: number | undefined;
    try {
      const result = await send(attempt);
      if (attempt === maxRetries) return result;
      delay = responseDelay(result.response);
      if (delay === undefined) return result;
      void result.response.body?.cancel().catch(() => undefined);
    } catch (error) {
      delay = failureDelay(error);
      if (delay === undefined || attempt === maxRetries) throw error;
    }
    await wait(delay === BACKOFF ? backoff(attempt) : delay, signal);
  }
}
