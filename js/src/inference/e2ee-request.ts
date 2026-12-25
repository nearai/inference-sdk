import * as v from 'valibot';
import { NO_ALIASING_HEADER } from '../cloud-api/connection';
import { InferenceRequestSchema } from '../schemas';
import { limitResponseBody } from '../transport/body';
import {
  isJsonContentType,
  isServerSentEventResponse,
  removeE2eeHeaders,
  removeTransformedBodyHeaders,
} from '../transport/headers';
import type {
  E2eeV4EndpointPath,
  E2eeVersion,
  PreparedE2eeRequest,
  PrepareE2eeChatRequestParams,
  PrepareE2eeV4RequestParams,
} from '../types/e2ee';
import type { InferenceRequestBody } from '../types/inference-client';
import type { JsonObject } from '../types/shared';
import { parseJsonBytes } from '../utils/common';
import {
  ApiError,
  invalidInput,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../utils/errors';
import {
  buildE2eeRequestAad,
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
  createClassicalFrameOpener,
  createE2eeV4SseTransform,
  E2EE_V4_SUPPORTED_ENDPOINTS,
  encryptE2eeV4Request,
  type OpenV4Frame,
  openV4Response,
} from './e2ee-v4';
import {
  isPqModelKey,
  type ModelKey,
  modelKeyPin,
  type PqModelKey,
  resolveKeyMode,
} from './model-key';
import { preparePqEnvelope } from './pq-e2ee-v4';
import type { PreparedRequest } from './protocol';

type DecodeInferenceRequestParams = {
  readonly request: Request;
};

type DecodedInferenceRequest = {
  body: InferenceRequestBody;
  rawBytes: Uint8Array;
  wireBytes: Uint8Array<ArrayBuffer>;
};

type DecryptE2eeResponseParams = {
  readonly response: Response;
  readonly clientKeyPair: E2eeClientKeyPair;
};

type EncryptionOptions = {
  request: Request;
  headers?: Headers;
  modelKey: ModelKey;
  version?: E2eeVersion;
  keyMode?: 'ephemeral';
};

function encryptedRequest(
  request: Request,
  headers: Headers,
  body: JsonObject,
  decryptResponse: PreparedE2eeRequest['decryptResponse'],
) {
  const requestBody = new TextEncoder().encode(JSON.stringify(body));
  return {
    request: new Request(request, { headers, body: requestBody }),
    requestBody,
    decryptResponse,
  };
}

// Keep the wire bytes internal to receipt capture.
function publicRequest({
  request,
  decryptResponse,
  context,
}: PreparedRequest): PreparedE2eeRequest {
  if (!decryptResponse)
    throw new VerificationError({ code: 'e2ee.model_public_key_required' });
  return { request, decryptResponse, ...context };
}

/**
 * Prepare one Chat Completions request using the supplied model E2EE key.
 *
 * Verify the model key first. By default, v4 encrypts the entire payload.
 * Select v3 to encrypt individual Chat fields. Each request gets a fresh key
 * pair and a matching decryptResponse function for JSON or SSE.
 */
export async function prepareE2eeChatRequest({
  request,
  modelKey,
  version = 4,
  keyMode,
}: PrepareE2eeChatRequestParams): Promise<PreparedE2eeRequest> {
  if (version !== 3 && version !== 4) {
    throw invalidInput({
      field: 'version',
      reason: 'unsupported_value',
      expected: '3 or 4',
      actual: String(version),
    });
  }
  keyMode = resolveKeyMode(modelKey, keyMode);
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
  const prepared = await prepareDecodedRequest(
    { request, modelKey, version },
    await decodeInferenceRequest({ request }),
    '/v1/chat/completions',
  );
  return publicRequest(prepared);
}

export async function prepareDecodedRequest(
  options: EncryptionOptions,
  decoded: DecodedInferenceRequest,
  endpointPath: E2eeV4EndpointPath,
) {
  if (options.version === 4)
    return prepareV4Body(options, endpointPath, decoded.body, decoded.rawBytes);
  const { request, modelKey } = options;
  request.signal.throwIfAborted();
  if (isPqModelKey(modelKey))
    throw invalidInput({
      field: 'version',
      reason: 'unsupported_value',
      expected: 'v4 for ML-DSA',
    });
  const clientKeyPair = createE2eeClientKeyPair(modelKey.signingAlgo);
  const associatedData = buildE2eeRequestAad({
    signingAlgo: modelKey.signingAlgo,
    publicKey: clientKeyPair.publicKey,
  });
  const encrypted = encryptE2eeChatRequest({
    body: decoded.body,
    modelKey: { ...modelKey, associatedData },
  });
  const headers = encryptionHeaders(options, clientKeyPair.publicKey, 3);
  headers.set('x-encrypt-all-fields', 'true');

  return encryptedRequest(request, headers, encrypted.body, (response) =>
    decryptResponse({ response, clientKeyPair }),
  );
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
}: PrepareE2eeV4RequestParams): Promise<PreparedE2eeRequest> {
  request.signal.throwIfAborted();
  if (request.method !== 'POST') {
    throw invalidInput({
      field: 'request',
      reason: 'unsupported_value',
      expected: 'a POST JSON request',
      actual: request.method,
    });
  }
  keyMode = resolveKeyMode(modelKey, keyMode);
  const resolvedPath = resolveV4EndpointPath(
    endpointPath === undefined ? request.url : endpointPath,
  );
  if (
    !isPqModelKey(modelKey) &&
    keyMode !== undefined &&
    (keyMode !== 'ephemeral' || resolvedPath !== '/v1/chat/completions')
  ) {
    throw invalidInput({
      field: 'keyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with v4 Chat Completions',
    });
  }
  const { body, rawBytes } = await decodeInferenceRequest({ request });
  const prepared = await prepareV4Body(
    { request, modelKey, keyMode },
    resolvedPath,
    body,
    rawBytes,
  );
  return publicRequest(prepared);
}

function encryptionHeaders(
  { request, modelKey, keyMode, headers: defaults }: EncryptionOptions,
  clientPublicKey: string,
  version: E2eeVersion,
) {
  const headers = new Headers(defaults ?? request.headers);
  removeTransformedBodyHeaders(headers);
  removeE2eeHeaders(headers);
  headers.set('content-type', 'application/json');
  headers.set('x-signing-algo', modelKey.signingAlgo);
  headers.set('x-client-pub-key', clientPublicKey);
  headers.set(
    'x-model-pub-key',
    keyMode === 'ephemeral' && !isPqModelKey(modelKey)
      ? modelKeyPin(modelKey)
      : modelKey.publicKey,
  );
  if (keyMode === 'ephemeral') headers.set('x-key-mode', keyMode);
  headers.set('x-encryption-version', String(version));
  headers.set(NO_ALIASING_HEADER, 'true');
  return headers;
}

async function preparePqRequest(
  options: EncryptionOptions,
  key: PqModelKey,
  path: E2eeV4EndpointPath,
  body: JsonObject,
  raw: Uint8Array,
) {
  const { request } = options;
  const prepared = await preparePqEnvelope(key, path, body, raw);
  request.signal.throwIfAborted();
  const headers = new Headers(options.headers ?? request.headers);
  removeTransformedBodyHeaders(headers);
  removeE2eeHeaders(headers);
  headers.set('content-type', 'application/json');
  headers.set('x-encryption-version', '4');
  headers.set('x-signing-algo', key.signingAlgo);
  headers.set('x-model-pub-key', prepared.pin);
  headers.set('x-key-mode', 'ephemeral');
  headers.set(NO_ALIASING_HEADER, 'true');
  const requestBody = new TextEncoder().encode(prepared.body);
  return {
    request: new Request(request, { headers, body: requestBody }),
    requestBody,
    context: { endpointPath: path, requestNonce: prepared.requestNonce },
    decryptResponse: (response: Response) =>
      decryptV4Response(
        response,
        prepared.open,
        body.stream === true,
        64 << 20,
      ),
  };
}

async function prepareV4Body(
  options: EncryptionOptions,
  resolvedPath: E2eeV4EndpointPath,
  body: JsonObject,
  rawBytes: Uint8Array,
) {
  const { request, modelKey } = options;
  request.signal.throwIfAborted();
  if (isPqModelKey(modelKey))
    return preparePqRequest(options, modelKey, resolvedPath, body, rawBytes);
  const clientKeyPair = createE2eeClientKeyPair(modelKey.signingAlgo);
  const encrypted = encryptE2eeV4Request({
    body,
    rawBodyBytes: rawBytes,
    endpointPath: resolvedPath,
    modelKey,
    clientKeyPair,
  });
  const headers = encryptionHeaders(options, clientKeyPair.publicKey, 4);

  const { signingAlgo, publicKey } = clientKeyPair;
  const { requestSharedSecret, requestNonce, endpointPath, outerStream } =
    encrypted;
  const open = createClassicalFrameOpener({
    replyKey: { signingAlgo, publicKey },
    requestSharedSecret,
    requestNonce,
    endpointPath,
  });
  return encryptedRequest(request, headers, encrypted.body, (response) =>
    decryptV4Response(response, open, outerStream),
  );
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

async function decryptV4Response(
  response: Response,
  open: OpenV4Frame,
  outerStream: boolean,
  limit?: number,
): Promise<Response> {
  if (!response.ok) return response;
  response = limitResponseBody(response, limit);
  const headers = new Headers(response.headers);
  removeTransformedBodyHeaders(headers);
  const init = {
    status: response.status,
    statusText: response.statusText,
    headers,
  };
  if (outerStream) {
    if (!isServerSentEventResponse(response) || response.body === null) {
      throw unexpectedContentType(response);
    }
    return new Response(
      response.body.pipeThrough(createE2eeV4SseTransform(open)),
      init,
    );
  }
  if (!isJsonContentType(response.headers.get('content-type'))) {
    throw unexpectedContentType(response);
  }
  const body = await readResponseJson(response);
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw invalidResponse();
  }
  const { rawText } = await openV4Response(open, body as JsonObject);
  headers.set('content-type', 'application/json');
  return new Response(rawText, init);
}

function unexpectedContentType(response: Response): VerificationError {
  void response.body?.cancel().catch(() => undefined);
  return new VerificationError({
    code: 'e2ee.decryption_failed',
    details: { field: 'content_type' },
  });
}

async function readRequestJson({
  request,
}: DecodeInferenceRequestParams): Promise<{
  readonly rawBytes: Uint8Array;
  readonly wireBytes: Uint8Array<ArrayBuffer>;
  readonly value: unknown;
}> {
  const { signal } = request;
  signal.throwIfAborted();
  try {
    // Keep the caller's request readable and abort our branch even if uploading stalls.
    const body = request
      .clone()
      .body?.pipeThrough(new TransformStream(), { signal });
    const bytes = new Uint8Array(await new Response(body).arrayBuffer());
    const hasUtf8Bom =
      bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
    const rawBytes = hasUtf8Bom ? bytes.subarray(3) : bytes;
    return { wireBytes: bytes, rawBytes, value: parseJsonBytes(bytes) };
  } catch (cause) {
    signal.throwIfAborted();
    throw invalidInput(
      {
        field: 'request body',
        reason: 'invalid_json',
        expected: 'a JSON inference request',
      },
      cause,
    );
  }
}

/** Keep the original entity for replay and the BOM-free JSON for v4 encryption. */
export async function decodeInferenceRequest(
  params: DecodeInferenceRequestParams,
): Promise<DecodedInferenceRequest> {
  const { wireBytes, rawBytes, value } = await readRequestJson(params);
  const parsed = v.safeParse(InferenceRequestSchema, value);
  if (!parsed.success)
    throw invalidInput({
      field: 'request body',
      reason: 'unsupported_value',
      expected: 'a JSON inference request with a string model',
    });
  return { wireBytes, rawBytes, body: parsed.output };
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
  const body = parseE2eeChatResponse({
    body: await readResponseJson(response),
  });
  const decrypted = decryptE2eeChatResponse({ body, clientKeyPair });
  headers.set('content-type', 'application/json');
  return new Response(JSON.stringify(decrypted), {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function readResponseJson(response: Response): Promise<unknown> {
  let bytes: ArrayBuffer;
  try {
    bytes = await response.arrayBuffer();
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
  try {
    return parseJsonBytes(bytes);
  } catch {
    throw invalidResponse();
  }
}

function invalidResponse(): ApiError {
  return new ApiError({
    code: 'api.invalid_response',
    details: {
      path: 'Chat Completions response',
      expected: 'an encrypted Chat Completions response',
      actual: 'invalid',
    },
  });
}
