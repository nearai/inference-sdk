import { Buffer } from 'buffer';
import { fetchMaterial, retryVerification } from '../transport/verification';
import { wrapVerificationError } from '../utils/errors';
import type { Download, VerifiedCache } from './verified-cache';

const KDS_RETRY_DELAY_MS = 10_000;

export function fetchSnpCollateral(
  url: string,
  cache: VerifiedCache<string>,
): Promise<Download<string>> {
  return cache.getEntry(url, () => download(url, cache));
}

async function download(
  url: string,
  cache: VerifiedCache<string>,
): Promise<Download<string>> {
  try {
    return await retryVerification(
      async (signal) => {
        // A parallel verification may have accepted an earlier download during backoff.
        const cached = cache.peek(url);
        if (cached) return cached;
        const { status, body } = await fetchMaterial(url, signal, {
          redirect: 'error',
        });
        if (status !== 200) throw new Error(`AMD KDS returned HTTP ${status}`);
        return cache.entry(url, Buffer.from(body).toString('hex'));
      },
      { rateLimitDelayMs: KDS_RETRY_DELAY_MS },
    );
  } catch (cause) {
    throw wrapVerificationError(
      { code: 'quote.collateral_unavailable', retryable: true },
      cause,
    );
  }
}
