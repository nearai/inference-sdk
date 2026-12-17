import { Buffer } from 'buffer';
import { AMD_KDS_API_URL } from '../utils/consts';
import { wrapVerificationError } from '../utils/errors';
import { responseDelay, wait } from './retry';

const CACHE_TTL_MS = 30_000;
const KDS_RETRY_DELAY_MS = 10_000;
const MAX_CACHE_ENTRIES = 64;
const cache = new Map<string, { value: string; expiresAt: number }>();
const pending = new Map<string, Promise<string>>();

export function fetchSnpCollateral(path: string): Promise<string> {
  const url = new URL(path, AMD_KDS_API_URL).href;
  const cached = cache.get(url);
  if (cached && performance.now() < cached.expiresAt) {
    return Promise.resolve(cached.value);
  }
  cache.delete(url);
  const active = pending.get(url);
  if (active) return active;
  const request = download(url)
    .then((value) => {
      if (cache.size >= MAX_CACHE_ENTRIES) {
        const oldest = cache.keys().next();
        if (!oldest.done) cache.delete(oldest.value);
      }
      cache.set(url, { value, expiresAt: performance.now() + CACHE_TTL_MS });
      return value;
    })
    .finally(() => pending.delete(url));
  pending.set(url, request);
  return request;
}

async function download(url: string): Promise<string> {
  const deadline = Date.now() + 15000;
  const signal = AbortSignal.timeout(15000);
  const get = () =>
    fetch(url, { signal, credentials: 'omit', redirect: 'error' });
  try {
    let response = await get();
    if (response.status === 429) {
      // KDS may send Retry-After without exposing it to browser JavaScript.
      const delay = responseDelay(response, KDS_RETRY_DELAY_MS);
      if (delay !== undefined && delay >= 0 && Date.now() + delay < deadline) {
        void response.body?.cancel().catch(() => undefined);
        await wait(delay, signal);
        response = await get();
      }
    }
    if (!response.ok) throw new Error(String(response.status));
    return Buffer.from(await response.arrayBuffer()).toString('hex');
  } catch (cause) {
    throw wrapVerificationError(
      { code: 'quote.collateral_unavailable', retryable: true },
      cause,
    );
  }
}
