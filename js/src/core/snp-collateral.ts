import { Buffer } from 'buffer';
import { AMD_KDS_API_URL } from '../utils/consts';
import { wrapVerificationError } from '../utils/errors';
import { responseDelay, wait } from './retry';

const pending = new Map<string, Promise<string>>();

export function fetchSnpCollateral(path: string): Promise<string> {
  const url = new URL(path, AMD_KDS_API_URL).href;
  const active = pending.get(url);
  if (active) return active;
  const request = download(url).finally(() => pending.delete(url));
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
      const delay = responseDelay(response);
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
