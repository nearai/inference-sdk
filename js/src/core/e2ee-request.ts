import { Buffer } from 'buffer';
import * as v from 'valibot';
import { ChatCompletionRequestSchema } from '../schemas';
import type {
  ClassicalE2eeModelKey,
  E2eeModelKey,
  E2eeV4EndpointPath,
  PreparedE2eeChatRequest,
  PrepareE2eeChatRequestParams,
  PrepareE2eeV4RequestParams,
} from '../types/e2ee';
import type {
  SecureChatCompletionRequest,
  SecureChatCompletionResponse,
  SecureChatJsonObject,
} from '../types/inference-client';
import { awaitWithAbort } from '../utils/abort';
import { hexToBuffer } from '../utils/common';
import {
  ApiError,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../utils/errors';
import { NO_ALIASING_HEADER } from './cloud-api';
import {
  buildE2eeRequestAad,
  canonicalE2eePublicKey,
  createE2eeClientKeyPair,
  type E2eeClientKeyPair,
} from './e2ee';
import {
  createE2eeChatSseTransform,
  decryptE2eeChatResponse,
  encryptE2eeChatRequest,
  parseE2eeChatResponse,
} from './e2ee-chat';
import {
  createE2eeV4SseTransform,
  decryptE2eeV4ResponseRaw,
  E2EE_V4_SUPPORTED_ENDPOINTS,
  encryptE2eeV4Request,
  STREAM_ENDPOINTS,
} from './e2ee-v4';
import { preparePQEnvelope } from './pq-e2ee-v4';
import { modelKeyPin } from './pq-model';

type DecodeChatRequestParams = {
  readonly request: Request;
};

type DecryptE2eeResponseParams = {
  readonly response: Response;
  readonly clientKeyPair: E2eeClientKeyPair;
};

/**
 * Prepare one Chat Completions request using the supplied model E2EE key.
 *
 * Each call creates a fresh encryption context. The returned decryption
 * operation handles JSON and SSE without exposing the private key. By default, v4 encrypts the full
 * payload. Select v3 to encrypt individual Chat fields.
 * The caller verifies the key's attestation before preparing the request.
 * This operation performs no network requests or completion-signature checks.
 */
export async function prepareE2eeChatRequest({
  request,
  modelKey,
  version = 4,
  keyMode,
}: PrepareE2eeChatRequestParams): Promise<PreparedE2eeChatRequest> {
  if (version !== 3 && version !== 4) {
    throw invalidInput({
      field: 'version',
      reason: 'unsupported_value',
      expected: '3 or 4',
      actual: String(version),
    });
  }
  if (keyMode !== undefined && version !== 4) {
    throw invalidInput({
      field: 'keyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with E2EE v4',
    });
  }
  if (version === 4) {
    return prepareE2eeV4Request({
      request,
      modelKey,
      ...(keyMode === undefined ? {} : { keyMode }),
      endpointPath: '/v1/chat/completions',
    });
  }
  request.signal.throwIfAborted();
  if (request.method !== 'POST') {
    throw invalidInput({
      field: 'request',
      reason: 'unsupported_value',
      expected: 'a POST Chat Completions request',
      actual: request.method,
    });
  }
  if (!isClassicalKey(modelKey)) {
    throw invalidInput({
      field: 'modelKey.signingAlgo',
      reason: 'unsupported_value',
      expected: 'ed25519 or ecdsa for E2EE v3',
    });
  }
  return prepareDecodedRequest(
    { request, modelKey, version },
    await decodeChatRequest({ request }),
  );
}

function isClassicalKey(key: E2eeModelKey): key is ClassicalE2eeModelKey {
  return key.signingAlgo === 'ed25519' || key.signingAlgo === 'ecdsa';
}

export function prepareDecodedRequest(
  {
    request,
    modelKey,
    version,
    keyMode,
  }: PrepareE2eeChatRequestParams & { modelKey: ClassicalE2eeModelKey },
  decoded: { body: SecureChatCompletionRequest; rawBytes: Uint8Array },
  endpointPath:
    | '/v1/chat/completions'
    | '/v1/embeddings'
    | '/v1/images/generations' = '/v1/chat/completions',
): PreparedE2eeChatRequest {
  if (version === 4)
    return prepareV4Body(
      request,
      modelKey,
      endpointPath,
      decoded.body,
      decoded.rawBytes,
      keyMode,
    );
  request.signal.throwIfAborted();
  const clientKeyPair = createE2eeClientKeyPair(modelKey.signingAlgo);
  const associatedData = buildE2eeRequestAad({
    signingAlgo: modelKey.signingAlgo,
    publicKey: clientKeyPair.publicKey,
  });
  const encrypted = encryptE2eeChatRequest({
    body: decoded.body,
    modelKey: { ...modelKey, associatedData },
  });
  const headers = new Headers(request.headers);
  removeTransformedBodyHeaders(headers);
  headers.set('content-type', 'application/json');
  removeE2eeHeaders(headers);
  headers.set('x-signing-algo', modelKey.signingAlgo);
  headers.set('x-client-pub-key', clientKeyPair.publicKey);
  headers.set('x-model-pub-key', modelKey.publicKey);
  headers.set('x-encryption-version', '3');
  headers.set(NO_ALIASING_HEADER, 'true');
  headers.set('x-encrypt-all-fields', 'true');

  return {
    request: new Request(request, {
      headers,
      body: JSON.stringify(encrypted.body),
    }),
    decryptResponse: (response) => decryptResponse({ response, clientKeyPair }),
  };
}

/**
 * Prepare any supported E2EE v4 JSON request (chat/text completions,
 * embeddings, rerank, score, or image generation) using the verified model key.
 */
export async function prepareE2eeV4Request({
  request,
  modelKey,
  endpointPath,
  keyMode,
}: PrepareE2eeV4RequestParams): Promise<PreparedE2eeChatRequest> {
  request.signal.throwIfAborted();
  if (request.method !== 'POST') {
    throw invalidInput({
      field: 'request',
      reason: 'unsupported_value',
      expected: 'a POST JSON request',
      actual: request.method,
    });
  }
  const resolvedPath = resolveV4EndpointPath(
    endpointPath === undefined ? request.url : endpointPath,
  );
  if (
    keyMode !== undefined &&
    (keyMode !== 'ephemeral' ||
      (isClassicalKey(modelKey) && resolvedPath !== '/v1/chat/completions'))
  ) {
    throw invalidInput({
      field: 'keyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with v4 Chat Completions or ML-DSA',
    });
  }
  const { rawBytes, value } = await readRequestJson({ request }, true);
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw invalidInput({
      field: 'request body',
      reason: 'unsupported_value',
      expected: 'a JSON object request with a string model',
    });
  }
  if (!isClassicalKey(modelKey)) {
    return prepareMLDSARequest(
      request,
      modelKey,
      resolvedPath,
      value as SecureChatJsonObject,
      rawBytes,
    );
  }
  return prepareV4Body(
    request,
    modelKey,
    resolvedPath,
    value as SecureChatJsonObject,
    rawBytes,
    keyMode,
  );
}

async function prepareMLDSARequest(
  request: Request,
  modelKey: Exclude<E2eeModelKey, ClassicalE2eeModelKey>,
  path: E2eeV4EndpointPath,
  body: SecureChatJsonObject,
  raw: Uint8Array,
): Promise<PreparedE2eeChatRequest> {
  const { signingAlgo: algorithm, publicKey, encryptionPublicKey } = modelKey;
  if (
    (algorithm !== 'ml-dsa-65' && algorithm !== 'ml-dsa-87') ||
    typeof publicKey !== 'string' ||
    typeof encryptionPublicKey !== 'string'
  ) {
    throw invalidInput({
      field: 'modelKey',
      reason: 'unsupported_value',
      expected: 'ML-DSA signing key and X-Wing encryption key',
    });
  }
  const { model, stream = false } = body;
  if (
    typeof model !== 'string' ||
    !model.trim() ||
    typeof stream !== 'boolean' ||
    (!STREAM_ENDPOINTS.has(path) && body.stream !== undefined)
  ) {
    throw invalidInput({
      field: 'request body',
      reason: 'unsupported_value',
      expected:
        'a model name and an optional boolean stream flag on streaming endpoints',
    });
  }
  const signing = hexToBuffer(publicKey, 'modelKey.publicKey');
  const encryption = hexToBuffer(
    encryptionPublicKey,
    'modelKey.encryptionPublicKey',
  );
  const pin = modelKeyPin({ algorithm, model, signing, encryption });
  const prepared = await preparePQEnvelope({
    algorithm,
    model,
    path,
    stream,
    raw,
    pin,
    encryption,
    signal: request.signal,
  });
  request.signal.throwIfAborted();
  const headers = new Headers(request.headers);
  removeTransformedBodyHeaders(headers);
  removeE2eeHeaders(headers);
  for (const [name, value] of Object.entries(prepared.headers))
    headers.set(name, value);

  return {
    request: new Request(request, { headers, body: prepared.body }),
    requestNonce: prepared.requestNonce,
    endpointPath: path,
    decryptResponse: async (response) => prepared.decryptResponse(response),
  };
}

function prepareV4Body(
  request: Request,
  modelKey: ClassicalE2eeModelKey,
  resolvedPath: E2eeV4EndpointPath,
  body: SecureChatJsonObject,
  rawBytes: Uint8Array,
  keyMode?: 'ephemeral',
): PreparedE2eeChatRequest {
  request.signal.throwIfAborted();
  const clientKeyPair = createE2eeClientKeyPair(modelKey.signingAlgo);
  const encrypted = encryptE2eeV4Request({
    body,
    rawBodyBytes: rawBytes,
    endpointPath: resolvedPath,
    modelKey,
    clientKeyPair,
  });
  const headers = new Headers(request.headers);
  removeTransformedBodyHeaders(headers);
  headers.set('content-type', 'application/json');
  removeE2eeHeaders(headers);
  headers.set('x-signing-algo', modelKey.signingAlgo);
  headers.set('x-client-pub-key', clientKeyPair.publicKey);
  headers.set('x-encryption-version', '4');
  if (keyMode === 'ephemeral') {
    const canonicalKey = canonicalE2eePublicKey(modelKey);
    // The routing pin uses X || Y without the SEC1 format byte for ECDSA.
    const pinnedKey =
      modelKey.signingAlgo === 'ecdsa'
        ? canonicalKey.subarray(1)
        : canonicalKey;
    headers.set('x-model-pub-key', Buffer.from(pinnedKey).toString('hex'));
    headers.set('x-key-mode', keyMode);
  } else {
    headers.set('x-model-pub-key', modelKey.publicKey);
  }
  headers.set(NO_ALIASING_HEADER, 'true');

  return {
    request: new Request(request, {
      headers,
      body: JSON.stringify(encrypted.body),
    }),
    endpointPath: encrypted.endpointPath,
    requestNonce: encrypted.requestNonce.slice(),
    decryptResponse: (response) =>
      decryptV4Response({
        response,
        replyKey: {
          signingAlgo: clientKeyPair.signingAlgo,
          publicKey: clientKeyPair.publicKey,
        },
        requestSharedSecret: encrypted.requestSharedSecret,
        requestNonce: encrypted.requestNonce,
        endpointPath: encrypted.endpointPath,
        outerStream: encrypted.outerStream,
      }),
  };
}

function resolveV4EndpointPath(url: string): E2eeV4EndpointPath {
  let pathname: string;
  try {
    pathname = new URL(url).pathname;
  } catch {
    pathname = url;
  }
  for (const supported of E2EE_V4_SUPPORTED_ENDPOINTS) {
    if (pathname === supported || pathname.endsWith(supported)) {
      return supported;
    }
  }
  throw invalidInput({
    field: 'endpointPath',
    reason: 'unsupported_value',
    expected: `one of ${E2EE_V4_SUPPORTED_ENDPOINTS.join(', ')}`,
    actual: pathname,
  });
}

async function decryptV4Response({
  response,
  replyKey,
  requestSharedSecret,
  requestNonce,
  endpointPath,
  outerStream,
}: {
  readonly response: Response;
  readonly replyKey: {
    readonly signingAlgo: E2eeClientKeyPair['signingAlgo'];
    readonly publicKey: string;
  };
  readonly requestSharedSecret: Uint8Array;
  readonly requestNonce: Uint8Array;
  readonly endpointPath: E2eeV4EndpointPath;
  readonly outerStream: boolean;
}): Promise<Response> {
  if (!response.ok) return response;
  const headers = new Headers(response.headers);
  removeTransformedBodyHeaders(headers);
  const isSse = isServerSentEventResponse(response);
  if (outerStream) {
    if (!isSse || response.body === null) {
      throw new VerificationError({
        code: 'e2ee.decryption_failed',
        details: { field: 'content_type' },
      });
    }
    return new Response(
      response.body.pipeThrough(
        createE2eeV4SseTransform({
          replyKey,
          requestSharedSecret,
          requestNonce,
          endpointPath,
        }),
      ),
      { status: response.status, statusText: response.statusText, headers },
    );
  }
  if (isSse || !isJsonContentType(response.headers.get('content-type'))) {
    throw new VerificationError({
      code: 'e2ee.decryption_failed',
      details: { field: 'content_type' },
    });
  }
  let text: string;
  try {
    text = await response.text();
  } catch (cause) {
    if (isApiError(cause) || isVerificationError(cause)) throw cause;
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource: 'completion', reason: 'response_body' },
        retryable: true,
      },
      { cause },
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw invalidResponse(cause);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw invalidResponse();
  }
  const { rawText } = decryptE2eeV4ResponseRaw({
    body: parsed as SecureChatJsonObject,
    replyKey,
    requestSharedSecret,
    requestNonce,
    endpointPath,
  });
  headers.set('content-type', 'application/json');
  return new Response(rawText, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function readRequestBytes({
  request,
}: DecodeChatRequestParams): Promise<Uint8Array> {
  request.signal.throwIfAborted();
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  const chunks: Uint8Array[] = [];
  let totalLength = 0;
  try {
    reader = request.clone().body?.getReader();
    if (reader !== undefined) {
      while (true) {
        const chunk = await awaitWithAbort({
          operation: reader.read(),
          signal: request.signal,
        });
        if (chunk.done) break;
        chunks.push(chunk.value);
        totalLength += chunk.value.byteLength;
      }
    }
    const rawBytes = new Uint8Array(totalLength);
    let offset = 0;
    for (const chunk of chunks) {
      rawBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return rawBytes;
  } catch (cause) {
    if (request.signal.aborted) {
      // A cloned stream's cancellation may wait for the other branch. Preserve
      // the caller's abort immediately instead of awaiting that cancellation.
      void reader?.cancel(request.signal.reason).catch(() => undefined);
      throw request.signal.reason;
    }
    throw invalidInput(
      {
        field: 'request body',
        reason: 'invalid_json',
        expected: 'a JSON Chat Completions request',
      },
      cause,
    );
  } finally {
    reader?.releaseLock();
  }
}

async function readRequestJson(
  { request }: DecodeChatRequestParams,
  strictUtf8: boolean,
): Promise<{
  readonly rawBytes: Uint8Array;
  readonly value: unknown;
}> {
  const bytes = await readRequestBytes({ request });
  const hasUtf8Bom =
    bytes.byteLength >= 3 &&
    bytes[0] === 0xef &&
    bytes[1] === 0xbb &&
    bytes[2] === 0xbf;
  const rawBytes = hasUtf8Bom ? bytes.subarray(3) : bytes;
  try {
    const text = new TextDecoder('utf-8', {
      fatal: strictUtf8,
      ignoreBOM: true,
    }).decode(rawBytes);
    return { rawBytes, value: JSON.parse(text) };
  } catch (cause) {
    throw invalidInput(
      {
        field: 'request body',
        reason: 'invalid_json',
        expected: 'a JSON Chat Completions request',
      },
      cause,
    );
  }
}

/** Internal Chat body reader shared by the public preparation and client paths. */
export async function decodeChatRequest(
  params: DecodeChatRequestParams,
  strictUtf8 = false,
) {
  const { rawBytes, value } = await readRequestJson(params, strictUtf8);
  const parsed = v.safeParse(ChatCompletionRequestSchema, value);
  if (!parsed.success)
    throw invalidInput({
      field: 'request body',
      reason: 'unsupported_value',
      expected: 'a JSON inference request with a string model',
    });
  return { rawBytes, body: parsed.output };
}

export function isServerSentEventResponse(response: Response): boolean {
  return isServerSentEventContentType(response.headers.get('content-type'));
}

export function mediaTypeEssence(contentType: string | null): string {
  if (contentType === null) return '';
  const semi = contentType.indexOf(';');
  const essence = semi === -1 ? contentType : contentType.slice(0, semi);
  return essence.trim().toLowerCase();
}

export function isJsonContentType(contentType: string | null): boolean {
  return mediaTypeEssence(contentType) === 'application/json';
}

export function isServerSentEventContentType(
  contentType: string | null,
): boolean {
  return mediaTypeEssence(contentType) === 'text/event-stream';
}

export function removeE2eeHeaders(headers: Headers): void {
  headers.delete('x-key-mode');
  headers.delete('x-signing-algo');
  headers.delete('x-client-pub-key');
  headers.delete('x-model-pub-key');
  headers.delete('x-encryption-version');
  headers.delete('x-encrypt-all-fields');
}

async function decryptResponse({
  response,
  clientKeyPair,
}: DecryptE2eeResponseParams): Promise<Response> {
  if (!response.ok) return response;
  const headers = new Headers(response.headers);
  removeTransformedBodyHeaders(headers);
  if (isServerSentEventResponse(response)) {
    if (response.body === null) throw invalidResponse();
    return new Response(
      response.body.pipeThrough(createE2eeChatSseTransform({ clientKeyPair })),
      { status: response.status, statusText: response.statusText, headers },
    );
  }
  const body = await decodeResponseBody(response);
  const decrypted = decryptE2eeChatResponse({ body, clientKeyPair });
  headers.set('content-type', 'application/json');
  return new Response(JSON.stringify(decrypted), {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/** Body metadata from before encryption or decryption no longer applies. */
export function removeTransformedBodyHeaders(headers: Headers): void {
  for (const name of [
    'content-length',
    'content-encoding',
    'content-md5',
    'digest',
    'content-digest',
    'repr-digest',
    'etag',
    'last-modified',
  ]) {
    headers.delete(name);
  }
}

async function decodeResponseBody(
  response: Response,
): Promise<SecureChatCompletionResponse> {
  let text: string;
  try {
    text = await response.text();
  } catch (cause) {
    if (isApiError(cause) || isVerificationError(cause)) throw cause;
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource: 'completion', reason: 'response_body' },
        retryable: true,
      },
      { cause },
    );
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (cause) {
    throw invalidResponse(cause);
  }
  return parseE2eeChatResponse({ body: value });
}

function invalidInput(
  details: Extract<
    ApiError['failure'],
    { code: 'api.invalid_input' }
  >['details'],
  cause?: unknown,
): ApiError {
  return new ApiError(
    { code: 'api.invalid_input', details },
    cause === undefined ? undefined : { cause },
  );
}

function invalidResponse(cause?: unknown): ApiError {
  return new ApiError(
    {
      code: 'api.invalid_response',
      details: {
        path: 'Chat Completions response',
        expected: 'an encrypted Chat Completions response',
        actual: 'invalid',
      },
    },
    cause === undefined ? undefined : { cause },
  );
}
