import {
  type DecodedInferenceRequest,
  decodeInferenceRequest,
} from '../boundaries/inference';
import { NO_ALIASING_HEADER } from '../cloud-api/connection';
import {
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
import type { JsonObject } from '../types/shared';
import type { ModelResponseContext } from '../types/verification';
import { invalidInput } from '../utils/errors';
import { buildE2eeRequestAad, createE2eeClientKeyPair } from './classical';
import {
  type ClassicalModelKey,
  isPqModelKey,
  type ModelKey,
  modelKeyPin,
  resolveKeyMode,
} from './model-key';
import { decryptV3Response, decryptV4Response } from './response';
import { encryptE2eeChatRequest } from './v3/chat';
import {
  createClassicalFrameOpener,
  encryptE2eeV4Request,
} from './v4/classical';
import { preparePqEnvelope } from './v4/pq';
import { E2EE_V4_SUPPORTED_ENDPOINTS, supportsPqEndpoint } from './v4/protocol';

type EncryptionOptions = {
  request: Request;
  headers?: Headers;
  modelKey: ModelKey;
  version: E2eeVersion;
  keyMode?: 'ephemeral';
};

type Envelope = {
  body: JsonObject;
  pin: string;
  clientPublicKey?: string;
  context?: ModelResponseContext;
  decryptResponse: PreparedE2eeRequest['decryptResponse'];
};

/** Encrypt a Chat request with a fresh key. Use v3 for field-level encryption. */
export async function prepareE2eeChatRequest({
  request,
  modelKey,
  version = 4,
  keyMode,
}: PrepareE2eeChatRequestParams): Promise<PreparedE2eeRequest> {
  if (version !== 3 && version !== 4)
    throw invalidInput({
      field: 'version',
      reason: 'unsupported_value',
      expected: '3 or 4',
      actual: String(version),
    });
  return prepareRequest(
    { request, modelKey, version, keyMode },
    '/v1/chat/completions',
  );
}

/** Bind a whole-body request to the endpoint that will receive it. */
export async function prepareE2eeV4Request({
  request,
  modelKey,
  keyMode,
  endpointPath,
}: PrepareE2eeV4RequestParams): Promise<PreparedE2eeRequest> {
  return prepareRequest(
    { request, modelKey, keyMode, version: 4 },
    endpointPath,
  );
}

async function prepareRequest(
  options: EncryptionOptions,
  path?: E2eeV4EndpointPath,
): Promise<PreparedE2eeRequest> {
  const { request, modelKey, version } = options;
  request.signal.throwIfAborted();
  if (request.method !== 'POST')
    throw invalidInput({
      field: 'request',
      reason: 'unsupported_value',
      expected:
        version === 3
          ? 'a POST Chat Completions request'
          : 'a POST JSON request',
      actual: request.method,
    });
  const keyMode = resolveKeyMode(modelKey, options.keyMode);
  const endpoint = resolveV4EndpointPath(path ?? request.url);
  if (
    isPqModelKey(modelKey) &&
    (!supportsPqEndpoint(endpoint) || new URL(request.url).search)
  )
    throw invalidInput({
      field: 'endpointPath',
      reason: 'unsupported_value',
      expected: 'a supported ML-DSA endpoint without a query',
    });
  if (keyMode !== undefined && version !== 4)
    throw invalidInput({
      field: 'keyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with E2EE v4',
    });
  if (
    keyMode !== undefined &&
    !isPqModelKey(modelKey) &&
    (keyMode !== 'ephemeral' || endpoint !== '/v1/chat/completions')
  )
    throw invalidInput({
      field: 'keyMode',
      reason: 'unsupported_value',
      expected: 'ephemeral with v4 Chat Completions',
    });
  const decoded = await decodeInferenceRequest(request);
  const prepared = await prepareDecodedRequest(
    { ...options, keyMode },
    decoded,
    endpoint,
  );
  return {
    request: prepared.request,
    decryptResponse: prepared.decryptResponse,
    ...prepared.context,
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
    if (pathname.endsWith(supported)) {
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

// The bytes handed to the transport are the bytes recorded for signature verification.
export async function prepareDecodedRequest(
  options: EncryptionOptions,
  decoded: DecodedInferenceRequest,
  endpoint: E2eeV4EndpointPath,
) {
  const { request } = options;
  request.signal.throwIfAborted();
  const envelope = await encryptBody(options, decoded, endpoint);
  request.signal.throwIfAborted();
  const requestBody = new TextEncoder().encode(JSON.stringify(envelope.body));
  const headers = encryptionHeaders(options, envelope);
  return {
    request: new Request(request, { headers, body: requestBody }),
    requestBody,
    context: envelope.context,
    decryptResponse: envelope.decryptResponse,
  };
}

function encryptionHeaders(
  { request, headers: defaults, modelKey, version, keyMode }: EncryptionOptions,
  { pin, clientPublicKey }: Envelope,
) {
  const headers = new Headers(defaults ?? request.headers);
  removeTransformedBodyHeaders(headers);
  removeE2eeHeaders(headers);
  headers.set('content-type', 'application/json');
  headers.set(NO_ALIASING_HEADER, 'true');
  headers.set('x-signing-algo', modelKey.signingAlgo);
  headers.set('x-model-pub-key', pin);
  headers.set('x-encryption-version', String(version));
  if (version === 3) headers.set('x-encrypt-all-fields', 'true');
  if (keyMode) headers.set('x-key-mode', keyMode);
  if (clientPublicKey) headers.set('x-client-pub-key', clientPublicKey);
  return headers;
}

async function encryptBody(
  { modelKey, version, keyMode }: EncryptionOptions,
  decoded: DecodedInferenceRequest,
  endpointPath: E2eeV4EndpointPath,
): Promise<Envelope> {
  if (isPqModelKey(modelKey)) {
    const { body, rawBytes } = decoded;
    const encrypted = await preparePqEnvelope(
      modelKey,
      endpointPath,
      body,
      rawBytes,
    );
    return {
      body: encrypted.body,
      pin: encrypted.pin,
      context: { endpointPath, requestNonce: encrypted.requestNonce },
      decryptResponse: (response) =>
        decryptV4Response(
          response,
          encrypted.open,
          body.stream === true,
          64 << 20,
        ),
    };
  }
  if (version === 3) return encryptV3(modelKey, decoded.body);
  return encryptV4(modelKey, decoded, endpointPath, keyMode);
}

function encryptV3(
  modelKey: ClassicalModelKey,
  body: DecodedInferenceRequest['body'],
): Envelope {
  const clientKeyPair = createE2eeClientKeyPair(modelKey.signingAlgo);
  const { signingAlgo, publicKey } = clientKeyPair;
  const associatedData = buildE2eeRequestAad({ signingAlgo, publicKey });
  const encrypted = encryptE2eeChatRequest({
    body,
    modelKey: { ...modelKey, associatedData },
  });
  return {
    body: encrypted.body,
    pin: modelKey.publicKey,
    clientPublicKey: publicKey,
    decryptResponse: (response) => decryptV3Response(response, clientKeyPair),
  };
}

function encryptV4(
  modelKey: ClassicalModelKey,
  { body, rawBytes }: DecodedInferenceRequest,
  endpointPath: E2eeV4EndpointPath,
  keyMode?: 'ephemeral',
): Envelope {
  const clientKeyPair = createE2eeClientKeyPair(modelKey.signingAlgo);
  const { signingAlgo, publicKey } = clientKeyPair;
  const encrypted = encryptE2eeV4Request({
    body,
    rawBodyBytes: rawBytes,
    endpointPath,
    modelKey,
    clientKeyPair,
  });
  const { requestSharedSecret, requestNonce, outerStream } = encrypted;
  const open = createClassicalFrameOpener({
    replyKey: { signingAlgo, publicKey },
    requestSharedSecret,
    requestNonce,
    endpointPath,
  });
  return {
    body: encrypted.body,
    pin: keyMode ? modelKeyPin(modelKey) : modelKey.publicKey,
    clientPublicKey: publicKey,
    decryptResponse: (response) =>
      decryptV4Response(response, open, outerStream),
  };
}
