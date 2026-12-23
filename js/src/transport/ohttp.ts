import {
  AEAD_AES_128_GCM,
  CipherSuite,
  KDF_HKDF_SHA256,
  KEM_DHKEM_X25519_HKDF_SHA256,
} from 'hpke';
import {
  type ChunkedHttpClientContext,
  ChunkedOHTTPClient,
  KeyConfig,
} from 'ohttp-ts';
import { resolveCloudApiBaseUrl } from '../cloud-api/connection';
import type { CreateOhttpFetchParams } from '../types/ohttp';
import {
  ApiError,
  VerificationError,
  isApiError,
  isVerificationError,
} from '../utils/errors';
import { E2EE_HEADER_NAMES } from './headers';
import { responseDelay, SendError, shouldRetryResponse } from './retry';

const INNER_HEADERS = new Set<string>([
  'host',
  'transfer-encoding',
  ...E2EE_HEADER_NAMES,
]);

/** Send requests using a key configuration authenticated by the caller. */
export function createOhttpFetch({
  keyConfig,
  baseUrl,
  fetch: transport = globalThis.fetch.bind(globalThis),
  forwardedHeaders = [],
}: CreateOhttpFetchParams): typeof globalThis.fetch {
  const relay = new URL('/ohttp', resolveCloudApiBaseUrl(baseUrl));
  const outerHeaderNames = new Set(
    forwardedHeaders
      .map((name) => name.toLowerCase())
      .filter(
        (name) => !name.startsWith('content-') && !INNER_HEADERS.has(name),
      ),
  );
  outerHeaderNames.add('authorization');
  const client = createClient(keyConfig);

  return async (input, init) => {
    const request = new Request(input, init);
    request.signal.throwIfAborted();
    if (new URL(request.url).origin !== relay.origin) {
      throw new ApiError({
        code: 'api.invalid_input',
        details: {
          field: 'request.url',
          reason: 'invalid_url',
          expected: 'the configured OHTTP origin',
        },
      });
    }

    const { body, context } = await encapsulate(client, request);
    request.signal.throwIfAborted();
    const headers = new Headers();
    for (const name of outerHeaderNames) {
      const value = request.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    headers.set('content-type', 'message/ohttp-chunked-req');
    const response = await sendToRelay(
      transport,
      relay,
      request,
      headers,
      body,
    );
    return decapsulate(context, response, request);
  };
}

function createClient(keyConfig: Uint8Array) {
  try {
    return new ChunkedOHTTPClient(
      new CipherSuite(
        KEM_DHKEM_X25519_HKDF_SHA256,
        KDF_HKDF_SHA256,
        AEAD_AES_128_GCM,
      ),
      KeyConfig.parse(keyConfig.slice()),
      { padding: 16_384 },
    );
  } catch (cause) {
    throw new VerificationError(
      { code: 'ohttp.key_config_invalid' },
      { cause },
    );
  }
}

async function encapsulate(client: ChunkedOHTTPClient, request: Request) {
  try {
    const { init, context } = await client.encapsulateRequest(request);
    // Browsers and pinned TLS transports may not support streaming uploads.
    const body = await new Response(init.body).arrayBuffer();
    return { body, context };
  } catch (cause) {
    request.signal.throwIfAborted();
    throw new VerificationError({ code: 'ohttp.encryption_failed' }, { cause });
  }
}

async function sendToRelay(
  transport: typeof globalThis.fetch,
  relay: URL,
  request: Request,
  headers: Headers,
  body: ArrayBuffer,
) {
  const { signal, credentials } = request;
  try {
    return await transport(
      new Request(relay, {
        method: 'POST',
        headers,
        body,
        signal,
        credentials,
        redirect: 'error',
      }),
    );
  } catch (cause) {
    signal.throwIfAborted();
    if (isApiError(cause) || isVerificationError(cause)) throw cause;
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource: 'ohttp', reason: 'request' },
        retryable: true,
      },
      { cause },
    );
  }
}

function relayStatusError(response: Response): ApiError {
  return new SendError(
    {
      code: 'api.http_status',
      details: { resource: 'ohttp', status: response.status },
      retryable: shouldRetryResponse(response),
    },
    responseDelay(response),
  );
}

async function decapsulate(
  context: ChunkedHttpClientContext,
  response: Response,
  { signal, method }: Request,
) {
  if (signal.aborted) {
    void response.body?.cancel(signal.reason).catch(() => undefined);
    throw signal.reason;
  }
  if (!response.ok) {
    void response.body?.cancel().catch(() => undefined);
    throw relayStatusError(response);
  }

  try {
    const decoded = await context.decapsulateResponse(response, { signal });
    if (method === 'HEAD') {
      // Even an empty entity must authenticate the final chunk and trailers.
      await decoded.body?.pipeTo(new WritableStream());
      return new Response(null, decoded);
    }
    if (decoded.body === null) return decoded;
    return new Response(authenticatedBody(decoded.body, signal), decoded);
  } catch (cause) {
    void response.body?.cancel(cause).catch(() => undefined);
    signal.throwIfAborted();
    throw decryptionFailed(cause);
  }
}

function authenticatedBody(
  body: ReadableStream<Uint8Array>,
  signal: AbortSignal,
): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  return new ReadableStream({
    async pull(controller) {
      try {
        const chunk = await reader.read();
        signal.throwIfAborted();
        if (chunk.done) {
          reader.releaseLock();
          controller.close();
        } else {
          controller.enqueue(chunk.value);
        }
      } catch (cause) {
        void reader.cancel(cause).catch(() => undefined);
        reader.releaseLock();
        controller.error(
          signal.aborted ? signal.reason : decryptionFailed(cause),
        );
      }
    },
    async cancel(reason) {
      try {
        await reader.cancel(reason);
      } finally {
        reader.releaseLock();
      }
    },
  });
}

function decryptionFailed(cause: unknown): VerificationError {
  return new VerificationError({ code: 'ohttp.decryption_failed' }, { cause });
}
