import { backoff, isNetworkFailure, retryAfter } from './backoff';
import { withRetries } from './retry';

const TIMEOUT_MS = 30_000;
const MAX_RETRIES = 2;

export function verificationDeadline() {
  return {
    expiresAt: performance.now() + TIMEOUT_MS,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  };
}

export type VerificationDeadline = ReturnType<typeof verificationDeadline>;

function transient(status: number) {
  return status === 408 || status === 429 || (status >= 500 && status < 600);
}

export class VerificationHttpError extends Error {
  readonly retryable: boolean;
  readonly delay?: number;

  constructor(
    readonly status: number,
    headers: Headers,
  ) {
    super(`Verification request failed (HTTP ${status})`);
    this.retryable =
      transient(status) && headers.get('x-should-retry') !== 'false';
    this.delay = retryAfter(headers);
  }
}

function retryDelay(
  error: unknown,
  attempt: number,
  rateLimitDelayMs?: number,
) {
  if (error instanceof VerificationHttpError) {
    if (!error.retryable) return;
    if (error.delay !== undefined) return error.delay;
    if (error.status === 429 && rateLimitDelayMs !== undefined)
      return rateLimitDelayMs;
  } else if (!isNetworkFailure(error)) return;
  return backoff(attempt);
}

type VerificationRequest<T> = (signal: AbortSignal) => Promise<T>;
type VerificationRetryOptions = {
  deadline?: VerificationDeadline;
  rateLimitDelayMs?: number;
};

// Retry one resource, including its body read. Parsing and verification stay outside.
export function retryVerification<T>(
  request: VerificationRequest<T>,
  {
    deadline = verificationDeadline(),
    rateLimitDelayMs,
  }: VerificationRetryOptions = {},
): Promise<T> {
  const { expiresAt, signal } = deadline;
  return withRetries(MAX_RETRIES, signal, () => request(signal), {
    failureDelay(error, attempt) {
      const delay = retryDelay(error, attempt, rateLimitDelayMs);
      if (delay !== undefined && performance.now() + delay < expiresAt)
        return delay;
    },
  });
}

type FetchMaterialOptions = {
  method?: 'POST';
  body?: string;
  redirect?: 'error';
};

export async function fetchMaterial(
  url: string,
  signal: AbortSignal,
  options: FetchMaterialOptions = {},
) {
  const response = await fetch(url, {
    cache: 'no-store',
    credentials: 'omit',
    signal,
    ...options,
    ...(options.body !== undefined && {
      headers: { 'content-type': 'application/json' },
    }),
  });
  const { status, headers } = response;
  if (!response.ok) {
    // A stalled error body must not hide a status or consume the retry budget.
    void response.body?.cancel().catch(() => undefined);
    throw new VerificationHttpError(status, headers);
  }
  const body = new Uint8Array(await response.arrayBuffer());
  return { status, headers, body };
}
