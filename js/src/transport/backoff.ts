export function retryAfter(headers: Headers): number | undefined {
  const ms = headers.get('retry-after-ms')?.trim();
  const raw = headers.get('retry-after')?.trim();
  let delay = ms ? Number(ms) : NaN;
  if (!(delay >= 0) && raw) {
    delay = Number(raw) * 1000;
    if (Number.isNaN(delay)) delay = Math.max(0, Date.parse(raw) - Date.now());
  }
  return delay >= 0 ? delay : undefined;
}

export function backoff(attempt: number): number {
  return 500 * 2 ** Math.min(attempt, 4) * (1 - Math.random() / 4);
}

export function isNetworkFailure(cause: unknown): boolean {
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
