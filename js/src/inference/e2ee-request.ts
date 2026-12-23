import { parseJsonBytes } from '../utils/common';
import { Buffer } from 'buffer';
import * as v from 'valibot';
import { InferenceRequestSchema } from '../schemas';
import {
  isJsonContentType,
  isServerSentEventResponse,
  removeE2eeHeaders,
  removeTransformedBodyHeaders,
} from '../transport/headers';
import type {
  E2eeVersion,
  E2eeV4EndpointPath,
  PreparedE2eeChatRequest,
  PrepareE2eeChatRequestParams,
  PrepareE2eeV4RequestParams,
} from '../types/e2ee';
import type {
  SecureChatCompletionRequest,
  SecureChatJsonObject,
} from '../types/inference-client';
import {
  ApiError,
  invalidInput,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../utils/errors';
import { NO_ALIASING_HEADER } from '../cloud-api/connection';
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
  type E2eeV4ResponseContext,
  encryptE2eeV4Request,
} from './e2ee-v4';

type DecodeInferenceRequestParams = {
  readonly request: Request;
};

type DecryptE2eeResponseParams = {
  readonly response: Response;
  readonly clientKeyPair: E2eeClientKeyPair;
};

type EncryptionOptions = PrepareE2eeChatRequestParams & { headers?: Headers };

function encryptedRequest(
  request: Request,
  headers: Headers,
  body: SecureChatJsonObject,
  decryptResponse: PreparedE2eeChatRequest['decryptResponse'],
) {
  const requestBody = new TextEncoder().encode(JSON.stringify(body));
  return {
    request: new Request(request, { headers, body: requestBody }),
    requestBody,
    decryptResponse,
  };
}

// Only the inference client retains the wire bytes for a receipt.
function publicRequest({ request, decryptResponse }: PreparedE2eeChatRequest) {
  return { request, decryptResponse };
}

/**
 * Prepare one Chat Completions request using the supplied model E2EE key.
 *
 * Each call creates a fresh response key pair. The returned decryption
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
  const prepared = prepareDecodedRequest(
    { request, modelKey, version },
    await decodeInferenceRequest({ request }),
    '/v1/chat/completions',
  );
  return publicRequest(prepared);
}

export function prepareDecodedRequest(
  options: EncryptionOptions,
  decoded: { body: SecureChatCompletionRequest; rawBytes: Uint8Array },
  endpointPath: E2eeV4EndpointPath,
) {
  if (options.version === 4)
    return prepareV4Body(options, endpointPath, decoded.body, decoded.rawBytes);
  const { request, modelKey } = options;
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
    (keyMode !== 'ephemeral' || resolvedPath !== '/v1/chat/completions')
  ) {
    throw invalidInput({
      field: 'keyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with v4 Chat Completions',
    });
  }
  const { body, rawBytes } = await decodeInferenceRequest({ request });
  const prepared = prepareV4Body(
    { request, modelKey, keyMode },
    resolvedPath,
    body,
    rawBytes,
  );
  return publicRequest(prepared);
}

function encryptionHeaders(
  { request, modelKey, headers: defaults }: EncryptionOptions,
  clientPublicKey: string,
  version: E2eeVersion,
) {
  const headers = new Headers(defaults ?? request.headers);
  removeTransformedBodyHeaders(headers);
  removeE2eeHeaders(headers);
  headers.set('content-type', 'application/json');
  headers.set('x-signing-algo', modelKey.signingAlgo);
  headers.set('x-client-pub-key', clientPublicKey);
  headers.set('x-model-pub-key', modelKey.publicKey);
  headers.set('x-encryption-version', String(version));
  headers.set(NO_ALIASING_HEADER, 'true');
  return headers;
}

function prepareV4Body(
  options: EncryptionOptions,
  resolvedPath: E2eeV4EndpointPath,
  body: SecureChatJsonObject,
  rawBytes: Uint8Array,
) {
  const { request, modelKey, keyMode } = options;
  request.signal.throwIfAborted();
  const clientKeyPair = createE2eeClientKeyPair(modelKey.signingAlgo);
  const encrypted = encryptE2eeV4Request({
    body,
    rawBodyBytes: rawBytes,
    endpointPath: resolvedPath,
    modelKey,
    clientKeyPair,
  });
  const headers = encryptionHeaders(options, clientKeyPair.publicKey, 4);
  if (keyMode === 'ephemeral') {
    const canonicalKey = canonicalE2eePublicKey(modelKey);
    // The routing pin uses X || Y without the SEC1 format byte for ECDSA.
    const pinnedKey =
      modelKey.signingAlgo === 'ecdsa'
        ? canonicalKey.subarray(1)
        : canonicalKey;
    headers.set('x-model-pub-key', Buffer.from(pinnedKey).toString('hex'));
    headers.set('x-key-mode', keyMode);
  }

  const { signingAlgo, publicKey } = clientKeyPair;
  const { requestSharedSecret, requestNonce, endpointPath, outerStream } =
    encrypted;
  const context = {
    replyKey: { signingAlgo, publicKey },
    requestSharedSecret,
    requestNonce,
    endpointPath,
  };
  return encryptedRequest(request, headers, encrypted.body, (response) =>
    decryptV4Response(response, context, outerStream),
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
  context: E2eeV4ResponseContext,
  outerStream: boolean,
): Promise<Response> {
  if (!response.ok) return response;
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
      response.body.pipeThrough(createE2eeV4SseTransform(context)),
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
  const { rawText } = decryptE2eeV4ResponseRaw({
    ...context,
    body: body as SecureChatJsonObject,
  });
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
) {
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
