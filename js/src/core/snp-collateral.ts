import { Buffer } from 'buffer';
import { AMD_KDS_API_URL } from '../utils/consts';
import { wrapVerificationError } from '../utils/errors';
import { type Download, VerifiedCache } from '../utils/verified-cache';
import { responseDelay, VERIFICATION_TIMEOUT_MS, wait } from './retry';

const KDS_RETRY_DELAY_MS = 10_000;
const cache = new VerifiedCache<string>();

export function fetchSnpCollateral(path: string): Promise<Download<string>> {
  const url = new URL(path, AMD_KDS_API_URL).href;
  return cache.getEntry(url, () => download(url));
}

export function evictSnpCrl(crl: Download<string>) {
  cache.evict(crl);
}

export function cacheVerifiedSnpCollateral(
  ...entries: (Download<string> | undefined)[]
) {
  for (const entry of entries) {
    if (entry) cache.remember(entry);
  }
}

async function download(url: string): Promise<Download<string>> {
  const deadline = performance.now() + VERIFICATION_TIMEOUT_MS;
  const signal = AbortSignal.timeout(VERIFICATION_TIMEOUT_MS);
  const get = () =>
    fetch(url, { signal, credentials: 'omit', redirect: 'error' });
  try {
    let response = await get();
    if (response.status === 429) {
      // KDS may send Retry-After without exposing it to browser JavaScript.
      const delay = responseDelay(response, KDS_RETRY_DELAY_MS);
      if (
        delay !== undefined &&
        delay >= 0 &&
        performance.now() + delay < deadline
      ) {
        void response.body?.cancel().catch(() => undefined);
        await wait(delay, signal);
        const cached = cache.peek(url);
        if (cached) return cached;
        response = await get();
      }
    }
    if (!response.ok) throw new Error(String(response.status));
    const value = Buffer.from(await response.arrayBuffer()).toString('hex');
    return cache.entry(url, value);
  } catch (cause) {
    throw wrapVerificationError(
      { code: 'quote.collateral_unavailable', retryable: true },
      cause,
    );
  }
}
