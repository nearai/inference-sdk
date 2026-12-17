import { Buffer } from 'buffer';
import { AMD_KDS_API_URL } from '../utils/consts';
import { wrapVerificationError } from '../utils/errors';
import { responseDelay, wait } from './retry';

const CACHE_TTL_MS = 30_000;
const KDS_RETRY_DELAY_MS = 10_000;
const MAX_CACHE_ENTRIES = 64;
type Collateral = { url: string; value: string; expiresAt: number };
const cache = new Map<string, Collateral>();
const pending = new Map<string, Promise<Collateral>>();

function cachedCollateral(url: string): Collateral | undefined {
  const cached = cache.get(url);
  if (cached && performance.now() < cached.expiresAt) {
    return cached;
  }
  cache.delete(url);
  return undefined;
}

export function fetchSnpCollateral(path: string): Promise<Collateral> {
  const url = new URL(path, AMD_KDS_API_URL).href;
  const cached = cachedCollateral(url);
  if (cached) return Promise.resolve(cached);
  const active = pending.get(url);
  if (active) return active;
  const request = download(url).finally(() => pending.delete(url));
  pending.set(url, request);
  return request;
}

export function evictSnpCrl(crl: Collateral) {
  if (cache.get(crl.url) === crl) cache.delete(crl.url);
}

export function cacheVerifiedSnpCollateral(
  ...entries: (Collateral | undefined)[]
) {
  const now = performance.now();
  for (const entry of entries) {
    if (!entry || entry.expiresAt <= now || cache.has(entry.url)) continue;
    if (cache.size >= MAX_CACHE_ENTRIES) {
      const oldest = cache.keys().next();
      if (!oldest.done) cache.delete(oldest.value);
    }
    cache.set(entry.url, entry);
  }
}

async function download(url: string): Promise<Collateral> {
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
        const cached = cachedCollateral(url);
        if (cached) return cached;
        response = await get();
      }
    }
    if (!response.ok) throw new Error(String(response.status));
    const value = Buffer.from(await response.arrayBuffer()).toString('hex');
    return { url, value, expiresAt: performance.now() + CACHE_TTL_MS };
  } catch (cause) {
    throw wrapVerificationError(
      { code: 'quote.collateral_unavailable', retryable: true },
      cause,
    );
  }
}
