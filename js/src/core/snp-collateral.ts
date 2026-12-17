import { Buffer } from 'buffer';
import { AMD_KDS_API_URL } from '../utils/consts';
import { wrapVerificationError } from '../utils/errors';
import { type Download, VerifiedCache } from '../utils/verified-cache';
import { responseDelay, wait } from './retry';

const KDS_RETRY_DELAY_MS = 10_000;
const cache = new VerifiedCache<string>();

export function fetchSnpCollateral(path: string): Promise<Download<string>> {
  const url = new URL(path, AMD_KDS_API_URL).href;
  return cache.get(url, () => download(url));
}

export function cacheVerifiedSnpCollateral(
  ...entries: (Download<string> | undefined)[]
) {
  for (const entry of entries) {
    if (entry) cache.remember(entry);
  }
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
