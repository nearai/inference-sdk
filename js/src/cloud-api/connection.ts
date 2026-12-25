import { isNetworkFailure } from '../transport/backoff';
import { limitResponseBody } from '../transport/body';
import {
  BACKOFF,
  type RequestResult,
  retryCount,
  retryRequest,
  shouldRetryResponse,
} from '../transport/retry';
import type { CloudApiOptions } from '../types/cloud-api';
import { isPqAlgorithm } from '../utils/algorithms';
import { parseJsonBytes } from '../utils/common';
import {
  ApiError,
  type ApiResource,
  invalidInput,
  isVerificationError,
} from '../utils/errors';

/** Set this on completion requests to reject model aliases before dispatch. */
export const NO_ALIASING_HEADER = 'x-no-aliasing';

/** Default production endpoint used when a helper does not select another one. */
export const DEFAULT_NEAR_AI_CLOUD_BASE_URL = 'https://cloud-api.near.ai/v1';

type GetCloudApiJsonParams = {
  readonly url: URL;
  readonly resource: ApiResource;
  readonly limit?: number;
  readonly extraHeaders?: HeadersInit;
};
type CreateCloudApiRequestParams = {
  readonly url: URL;
  readonly extraHeaders?: HeadersInit;
  readonly authenticate?: boolean;
};
type MergeCloudApiRequestHeadersParams = {
  readonly configuration: CloudApiRequestConfiguration;
  readonly requestHeaders?: HeadersInit;
  readonly authenticate?: boolean;
};
/** Request headers shared by catalog, evidence and inference operations. */
export type CloudApiRequestConfiguration = {
  readonly apiKey?: string;
  readonly defaultHeaders: Headers;
};

/** Read the static headers used for every SDK request. */
export function createCloudApiRequestConfiguration(
  options: Pick<CloudApiOptions, 'apiKey' | 'headers'>,
): CloudApiRequestConfiguration {
  try {
    const defaultHeaders = new Headers(options.headers);
    if (options.apiKey !== undefined) defaultHeaders.delete('api-key');
    return { apiKey: options.apiKey, defaultHeaders };
  } catch (cause) {
    throw invalidHeaderInput('headers', cause);
  }
}

/** Merge request headers while preserving explicitly configured authentication. */
export function mergeCloudApiRequestHeaders({
  configuration,
  requestHeaders,
  authenticate = true,
}: MergeCloudApiRequestHeadersParams): Headers {
  const headers = new Headers(configuration.defaultHeaders);
  try {
    for (const [name, value] of new Headers(requestHeaders)) {
      headers.set(name, value);
    }
  } catch (cause) {
    throw invalidHeaderInput('headers', cause);
  }
  if (!authenticate) {
    for (const name of ['authorization', 'api-key', 'x-api-key']) {
      headers.delete(name);
    }
    return headers;
  }
  try {
    if (configuration.apiKey !== undefined) {
      headers.delete('api-key');
      headers.set('authorization', `Bearer ${configuration.apiKey}`);
    } else {
      const authorization = configuration.defaultHeaders.get('authorization');
      if (authorization === null) headers.delete('authorization');
      else headers.set('authorization', authorization);
    }
    return headers;
  } catch (cause) {
    throw invalidHeaderInput(
      configuration.apiKey === undefined ? 'headers' : 'apiKey',
      cause,
    );
  }
}

export type CloudApiConnection = {
  maxRetries: number;
  baseUrl: string;
  request: CloudApiRequestConfiguration;
  fetch?: (request: Request) => Promise<Response>;
};

export function resolveCloudApiOptions(
  options: CloudApiOptions,
): CloudApiConnection {
  return {
    baseUrl: resolveCloudApiBaseUrl(options.baseUrl),
    maxRetries: retryCount(options.maxRetries ?? 0),
    request: createCloudApiRequestConfiguration(options),
    fetch: options.fetch,
  };
}

export function createRequest(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
): Request {
  try {
    return new Request(input, init);
  } catch (cause) {
    throw invalidInput(
      {
        field: 'request',
        reason: 'invalid_url',
        expected: 'a valid HTTP request',
      },
      cause,
    );
  }
}

export function createCloudApiRequest(
  configuration: CloudApiRequestConfiguration,
  { url, extraHeaders = {}, authenticate = true }: CreateCloudApiRequestParams,
): Request {
  return new Request(url, {
    headers: mergeCloudApiRequestHeaders({
      configuration,
      requestHeaders: extraHeaders,
      authenticate,
    }),
    redirect: 'error',
  });
}

export async function getCloudApiJson(
  {
    request: config,
    fetch: send = globalThis.fetch,
    maxRetries,
  }: CloudApiConnection,
  { url, resource, limit, extraHeaders = {} }: GetCloudApiJsonParams,
): Promise<unknown> {
  const request = createCloudApiRequest(config, {
    url,
    extraHeaders,
  });
  const { data } = await requestCloudApiJson(
    request,
    resource,
    maxRetries,
    async () => ({ response: await send(request) }),
    limit,
  );
  return data;
}

type CloudApiSend<T> = () => Promise<T>;

// Keep the response metadata (including a Gateway TLS peer) and body from the same attempt.
export async function requestCloudApiJson<T extends RequestResult>(
  request: Request,
  resource: ApiResource,
  maxRetries: number,
  send: CloudApiSend<T>,
  limit?: number,
) {
  const extraStatuses =
    resource === 'completion_signature' ? [425, 404] : [425];
  const { result, body, response } = await retryRequest(
    maxRetries,
    request.signal,
    () => readAttempt(send, resource, limit),
    { extraStatuses, failureDelay: networkDelay },
  );
  if (!response.ok) {
    void response.body?.cancel().catch(() => undefined);
    throw new ApiError({
      code: 'api.http_status',
      details: { resource, status: response.status },
      retryable: shouldRetryResponse(response, extraStatuses),
    });
  }
  try {
    const data: unknown = parseJsonBytes(body);
    return { result, data };
  } catch (cause) {
    throw new ApiError(
      { code: 'api.invalid_json', details: { resource } },
      { cause },
    );
  }
}

function networkDelay(error: unknown) {
  if (error instanceof ApiError && isNetworkFailure(error.cause))
    return BACKOFF;
}

export function metadataLimit(signingAlgo?: string) {
  return isPqAlgorithm(signingAlgo) ? 8 << 20 : undefined;
}

async function readAttempt<T extends RequestResult>(
  send: CloudApiSend<T>,
  resource: ApiResource,
  limit?: number,
) {
  let reason: 'request' | 'response_body' = 'request';
  try {
    const result = await send();
    const { response } = result;
    reason = 'response_body';
    const body = response.ok
      ? await limitResponseBody(response, limit).arrayBuffer()
      : new ArrayBuffer(0);
    return { result, response, body };
  } catch (cause) {
    if (cause instanceof ApiError || isVerificationError(cause)) throw cause;
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource, reason },
        retryable: true,
      },
      { cause },
    );
  }
}

export function resolveCloudApiBaseUrl(
  baseUrl = DEFAULT_NEAR_AI_CLOUD_BASE_URL,
): string {
  let resolvedBaseUrl: URL;
  try {
    resolvedBaseUrl = new URL(baseUrl);
  } catch {
    throw invalidBaseUrl();
  }
  if (
    (resolvedBaseUrl.protocol !== 'http:' &&
      resolvedBaseUrl.protocol !== 'https:') ||
    resolvedBaseUrl.hostname === '' ||
    resolvedBaseUrl.username !== '' ||
    resolvedBaseUrl.password !== '' ||
    baseUrl.includes('?') ||
    baseUrl.includes('#')
  ) {
    throw invalidBaseUrl();
  }
  resolvedBaseUrl.pathname = `${resolvedBaseUrl.pathname.replace(/\/+$/, '')}/`;
  return resolvedBaseUrl.toString();
}

function invalidBaseUrl(): ApiError {
  return new ApiError({
    code: 'api.invalid_input',
    details: {
      field: 'baseUrl',
      reason: 'invalid_url',
      expected: 'an absolute HTTP(S) URL without a query or fragment',
    },
  });
}

function invalidHeaderInput(
  field: 'apiKey' | 'headers',
  cause: unknown,
): ApiError {
  return new ApiError(
    {
      code: 'api.invalid_input',
      details: {
        field,
        reason: 'invalid_header_value',
        expected: 'an HTTP header value',
      },
    },
    { cause },
  );
}
