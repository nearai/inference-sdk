import { ProviderTimeoutError } from './attempt';
import {
  BACKOFF,
  getRetryDelay,
  responseDelay,
  withRetries,
} from '../../transport/retry';
import type { CloudApiConnection } from '../connection';

export type ProviderSend = (
  request: Request,
  deadline?: AbortSignal,
) => Promise<Response>;

export type ProviderOptions = {
  cloud: Pick<CloudApiConnection, 'baseUrl' | 'request' | 'maxRetries'>;
  startRequest: () => ProviderSend;
};

type CallWithResponse = { asResponse(): Promise<Response> };
type ProviderCallFactory<T extends CallWithResponse> = () => T;

// One SDK call owns its receipt registration and original serialized body.
// Each attempt uses the native client's new request deadline.
export function createProviderRequest(
  provider: ProviderOptions,
  maxRetries: number,
) {
  const send = provider.startRequest();
  let original: { request: Request; body: ArrayBuffer } | undefined;
  let canRetry = false;
  // Native clients wrap fetch failures. Save the retry decision before they do.
  let delay: number | undefined;

  async function sendAttempt(request: Request, deadline = request.signal) {
    if (!maxRetries) return send(request);
    original ??= { request, body: await request.arrayBuffer() };
    const wire = new Request(original.request, {
      body: original.body,
      signal: deadline,
    });
    let response: Response;
    try {
      response = await send(wire, deadline);
    } catch (error) {
      delay =
        error instanceof ProviderTimeoutError ? BACKOFF : getRetryDelay(error);
      throw error;
    }
    if (!canRetry) return response;
    delay = responseDelay(response);
    if (delay === undefined) return response;
    // Do not wait for a stalled error body before starting backoff.
    void response.body?.cancel().catch(() => undefined);
    throw new Error(`Retryable inference response (${response.status})`);
  }

  function run<T extends CallWithResponse>(
    caller: AbortSignal | null | undefined,
    create: ProviderCallFactory<T>,
  ) {
    return withRetries(
      maxRetries,
      caller ?? new AbortController().signal,
      async (index) => {
        canRetry = index < maxRetries;
        delay = undefined;
        const call = create();
        return { response: await call.asResponse(), call };
      },
      { failureDelay: () => delay },
    );
  }

  return { send: sendAttempt, run };
}
