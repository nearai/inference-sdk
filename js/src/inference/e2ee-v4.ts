import { Buffer } from 'buffer';
import { createScanner } from 'jsonc-parser';
import nacl from 'tweetnacl';
import type { E2eeModelKey, E2eeV4EndpointPath } from '../types/e2ee';
import type { SecureChatJsonObject } from '../types/inference-client';
import { concatChunks, hexToBuffer, utf8 } from '../utils/common';
import {
  ApiError,
  decryptionFailed,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../utils/errors';
import { drainSseRecords, parseSseFields, sseRecordRanges } from '../utils/sse';
import {
  canonicalE2eePublicKey,
  decryptE2eeSymmetric,
  deriveHkdfSha256,
  type E2eeClientKeyPair,
  encryptE2eeBytesWithSharedSecret,
  encryptE2eeSymmetric,
  symmetricNonceBytes,
} from './e2ee';
import {
  decodeE2eeV4ResponseFrame,
  E2EE_V4_REQUEST_NONCE_BYTES,
  encodeE2eeV4RequestFrame,
  encodeE2eeV4ResponseFrame,
} from './e2ee-v4-frames';

export const E2EE_V4_REQUEST_DOMAIN = 'nearai-e2ee-request-v4';
export const E2EE_V4_RESPONSE_KEY_DOMAIN = 'nearai-e2ee-response-key-v4';
export const E2EE_V4_RESPONSE_DOMAIN = 'nearai-e2ee-response-v4';
export const E2EE_V4_RESPONSE_SALT_BYTES = 16;

export const E2EE_V4_FRAME_KIND_RESPONSE = 1 as const;
export const E2EE_V4_FRAME_KIND_STREAM_EVENT = 2 as const;
export const E2EE_V4_FRAME_KIND_STREAM_END = 3 as const;
export const E2EE_V4_FRAME_KIND_STREAM_ABORT = 4 as const;

export type E2eeV4FrameKind =
  | typeof E2EE_V4_FRAME_KIND_RESPONSE
  | typeof E2EE_V4_FRAME_KIND_STREAM_EVENT
  | typeof E2EE_V4_FRAME_KIND_STREAM_END
  | typeof E2EE_V4_FRAME_KIND_STREAM_ABORT;

const AUTH_TAG_BYTES = 16;
const SHARED_SECRET_BYTES = 32;

const STREAM_ENDPOINTS = new Set<string>([
  '/v1/chat/completions',
  '/v1/completions',
]);

function validOuterMetadata(key: string, value: unknown): boolean {
  switch (key) {
    case 'id':
      return value == null || (typeof value === 'string' && value.length > 0);
    case 'object':
    case 'model':
    case 'service_tier':
      return value == null || typeof value === 'string';
    case 'created':
      return value == null || Number.isSafeInteger(value);
    case 'usage':
      return value == null || asJsonObject(value) !== undefined;
    default:
      return false;
  }
}

function validateV4OuterEnvelope(
  obj: SecureChatJsonObject,
  allowedCiphertextKeys: readonly string[],
  isSse: boolean,
): void {
  for (const key of Object.keys(obj)) {
    if (allowedCiphertextKeys.includes(key)) continue;
    if (!validOuterMetadata(key, obj[key])) {
      throw decryptionFailed(
        isSse && key === 'error' ? 'sse_unauthenticated_error' : key,
      );
    }
  }
}

// The payload is already valid JSON. Read the original tokens because JSON.parse
// turns 1, 1.0 and 1e0 into the same number. Depth counts objects only.
function findJsonNumberToken(
  rawJson: string,
  key: string,
  targetDepth: number,
): string | undefined {
  const scanner = createScanner(rawJson, true);
  function nextToken() {
    scanner.scan();
    return rawJson.slice(scanner.getTokenOffset(), scanner.getPosition());
  }

  const quotedKey = JSON.stringify(key);
  let depth = 0;
  let previous = '';
  for (let token = nextToken(); token; token = nextToken()) {
    if (token === '{') depth++;
    if (token === '}') depth--;
    if (token === ':' && depth === targetDepth && previous === quotedKey) {
      return nextToken();
    }
    previous = token;
  }
  return undefined;
}

function isExactNonNegativeIntToken(token: string | undefined): boolean {
  return token !== undefined && /^(?:0|[1-9][0-9]*)$/.test(token);
}

function isExactSignedIntToken(token: string | undefined): boolean {
  return token !== undefined && /^-?(?:0|[1-9][0-9]*)$/.test(token);
}

export const E2EE_V4_SUPPORTED_ENDPOINTS: readonly E2eeV4EndpointPath[] = [
  '/v1/chat/completions',
  '/v1/completions',
  '/v1/embeddings',
  '/v1/rerank',
  '/v1/score',
  '/v1/images/generations',
];

export type BuildE2eeV4RequestAadParams = {
  readonly replyKey: E2eeModelKey;
  readonly endpointPath: string;
  readonly outerModel: string;
  readonly outerStream: boolean;
};

/** Build canonical E2EE v4 request AAD. */
export function buildE2eeV4RequestAad({
  replyKey,
  endpointPath,
  outerModel,
  outerStream,
}: BuildE2eeV4RequestAadParams): Uint8Array {
  const canonicalKey = canonicalE2eePublicKey(replyKey);
  const suiteId = replyKey.signingAlgo === 'ecdsa' ? 1 : 2;
  return Buffer.concat([
    utf8(E2EE_V4_REQUEST_DOMAIN),
    Buffer.from([suiteId]),
    Buffer.from(canonicalKey),
    Buffer.from([0]),
    utf8(endpointPath),
    Buffer.from([0]),
    utf8(outerModel),
    Buffer.from([0, outerStream ? 1 : 0]),
  ]);
}

export type DeriveE2eeV4ResponseKeyParams = {
  readonly sharedSecret: Uint8Array;
  readonly responseSalt: Uint8Array;
  readonly replyKey: E2eeModelKey;
  readonly requestNonce: Uint8Array;
};

/** Derive the per-execution symmetric response key via HKDF-SHA256. */
export function deriveE2eeV4ResponseKey({
  sharedSecret,
  responseSalt,
  replyKey,
  requestNonce,
}: DeriveE2eeV4ResponseKeyParams): Uint8Array {
  if (
    sharedSecret.length !== SHARED_SECRET_BYTES ||
    responseSalt.length !== E2EE_V4_RESPONSE_SALT_BYTES ||
    requestNonce.length !== E2EE_V4_REQUEST_NONCE_BYTES
  ) {
    throw decryptionFailed('response_key');
  }
  const canonicalKey = canonicalE2eePublicKey(replyKey);
  const suiteId = replyKey.signingAlgo === 'ecdsa' ? 1 : 2;
  const info = Buffer.concat([
    utf8(E2EE_V4_RESPONSE_KEY_DOMAIN),
    Buffer.from([suiteId]),
    Buffer.from(canonicalKey),
    Buffer.from([0]),
    Buffer.from(requestNonce),
  ]);
  return deriveHkdfSha256({
    ikm: sharedSecret,
    salt: responseSalt,
    info,
    length: SHARED_SECRET_BYTES,
  });
}

export type BuildE2eeV4ResponseAadParams = {
  readonly replyKey: E2eeModelKey;
  readonly requestNonce: Uint8Array;
  readonly responseSalt: Uint8Array;
  readonly endpointPath: string;
  readonly outerStream: boolean;
  readonly frameKind: E2eeV4FrameKind;
  readonly chunkSeq: number | bigint;
  readonly isFinal: boolean;
};

/** Build canonical E2EE v4 response AAD. */
export function buildE2eeV4ResponseAad({
  replyKey,
  requestNonce,
  responseSalt,
  endpointPath,
  outerStream,
  frameKind,
  chunkSeq,
  isFinal,
}: BuildE2eeV4ResponseAadParams): Uint8Array {
  if (
    requestNonce.length !== E2EE_V4_REQUEST_NONCE_BYTES ||
    responseSalt.length !== E2EE_V4_RESPONSE_SALT_BYTES
  ) {
    throw decryptionFailed('response_aad');
  }
  const canonicalKey = canonicalE2eePublicKey(replyKey);
  const suiteId = replyKey.signingAlgo === 'ecdsa' ? 1 : 2;
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(BigInt(chunkSeq), 0);
  return Buffer.concat([
    utf8(E2EE_V4_RESPONSE_DOMAIN),
    Buffer.from([suiteId]),
    Buffer.from(canonicalKey),
    Buffer.from([0]),
    Buffer.from(requestNonce),
    Buffer.from([0]),
    Buffer.from(responseSalt),
    Buffer.from([0]),
    utf8(endpointPath),
    Buffer.from([0, outerStream ? 1 : 0, 0, frameKind, 0]),
    seqBuf,
    Buffer.from([isFinal ? 1 : 0]),
  ]);
}

export type EncryptE2eeV4RequestParams = {
  readonly body: SecureChatJsonObject;
  readonly rawBodyBytes?: Uint8Array;
  readonly endpointPath: E2eeV4EndpointPath;
  readonly modelKey: E2eeModelKey;
  readonly clientKeyPair: E2eeClientKeyPair;
  readonly clientUnixSecs?: number | bigint;
  readonly requestNonce?: Uint8Array;
};

export type EncryptedE2eeV4Request = {
  readonly body: SecureChatJsonObject;
  readonly requestNonce: Uint8Array;
  readonly requestSharedSecret: Uint8Array;
  readonly endpointPath: E2eeV4EndpointPath;
  readonly outerStream: boolean;
};

/** Wrap and encrypt a full request JSON body into an E2EE v4 outer envelope. */
export function encryptE2eeV4Request({
  body,
  rawBodyBytes,
  endpointPath,
  modelKey,
  clientKeyPair,
  clientUnixSecs,
  requestNonce,
}: EncryptE2eeV4RequestParams): EncryptedE2eeV4Request {
  const outerModel = body.model;
  if (typeof outerModel !== 'string' || outerModel.trim() === '') {
    throw new ApiError({
      code: 'api.invalid_input',
      details: {
        field: 'model',
        reason: 'unsupported_value',
        expected: 'a non-empty string model name',
      },
    });
  }
  const supportsStream = STREAM_ENDPOINTS.has(endpointPath);
  const rawStream = body.stream;
  if (
    supportsStream &&
    rawStream !== undefined &&
    rawStream !== null &&
    typeof rawStream !== 'boolean'
  ) {
    throw new ApiError({
      code: 'api.invalid_input',
      details: {
        field: 'stream',
        reason: 'unsupported_value',
        expected: 'a boolean stream flag',
      },
    });
  }
  const outerStream = supportsStream && rawStream === true;
  const nonce = requestNonce ?? nacl.randomBytes(E2EE_V4_REQUEST_NONCE_BYTES);
  const unixSecs = clientUnixSecs ?? BigInt(Math.floor(Date.now() / 1000));
  const innerJsonBytes = rawBodyBytes ?? utf8(JSON.stringify(body));
  const frame = encodeE2eeV4RequestFrame({
    clientUnixSecs: unixSecs,
    requestNonce: nonce,
    innerJsonBytes,
  });
  const associatedData = buildE2eeV4RequestAad({
    replyKey: {
      signingAlgo: clientKeyPair.signingAlgo,
      publicKey: clientKeyPair.publicKey,
    },
    endpointPath,
    outerModel,
    outerStream,
  });
  const { ciphertext: encryptedRequest, sharedSecret: requestSharedSecret } =
    encryptE2eeBytesWithSharedSecret({
      plaintext: frame,
      modelKey: { ...modelKey, associatedData },
    });

  const envelope: SecureChatJsonObject = supportsStream
    ? {
        model: outerModel,
        stream: outerStream,
        encrypted_request: encryptedRequest,
      }
    : {
        model: outerModel,
        encrypted_request: encryptedRequest,
      };
  return {
    body: envelope,
    requestNonce: new Uint8Array(nonce),
    requestSharedSecret,
    endpointPath,
    outerStream,
  };
}

export type EncryptE2eeV4BlobParams = {
  readonly payload: SecureChatJsonObject;
  readonly rawPayloadBytes?: Uint8Array;
  readonly replyKey: E2eeModelKey;
  readonly requestSharedSecret: Uint8Array;
  readonly requestNonce: Uint8Array;
  readonly responseSalt: Uint8Array;
  readonly endpointPath: string;
  readonly outerStream: boolean;
  readonly frameKind: E2eeV4FrameKind;
  readonly chunkSeq: number | bigint;
  readonly isFinal: boolean;
  readonly nonce?: Uint8Array;
};

/** Encrypt a v4 response JSON payload using the derived symmetric response key. */
export function encryptE2eeV4Blob({
  payload,
  rawPayloadBytes,
  replyKey,
  requestSharedSecret,
  requestNonce,
  responseSalt,
  endpointPath,
  outerStream,
  frameKind,
  chunkSeq,
  isFinal,
  nonce,
}: EncryptE2eeV4BlobParams): string {
  const responseKey = deriveE2eeV4ResponseKey({
    sharedSecret: requestSharedSecret,
    responseSalt,
    replyKey,
    requestNonce,
  });
  const associatedData = buildE2eeV4ResponseAad({
    replyKey,
    requestNonce,
    responseSalt,
    endpointPath,
    outerStream,
    frameKind,
    chunkSeq,
    isFinal,
  });
  const frame = encodeE2eeV4ResponseFrame(
    rawPayloadBytes ?? utf8(JSON.stringify(payload)),
  );
  const encrypted = encryptE2eeSymmetric({
    signingAlgo: replyKey.signingAlgo,
    key: responseKey,
    ...(nonce === undefined ? {} : { nonce }),
    plaintext: frame,
    associatedData,
  });
  return Buffer.concat([
    Buffer.from(responseSalt),
    Buffer.from(encrypted.nonce),
    Buffer.from(encrypted.ciphertextWithTag),
  ]).toString('hex');
}

export type DecryptE2eeV4PayloadParams = {
  readonly ciphertext: string;
  readonly replyKey: E2eeModelKey;
  readonly requestSharedSecret: Uint8Array;
  readonly requestNonce: Uint8Array;
  readonly endpointPath: string;
  readonly outerStream: boolean;
  readonly frameKind: E2eeV4FrameKind;
  readonly chunkSeq: number | bigint;
  readonly isFinal: boolean;
  readonly field: string;
  readonly expectedResponseSalt?: Uint8Array | undefined;
};

export type DecryptedE2eeV4Payload = {
  readonly payload: SecureChatJsonObject;
  readonly responseSalt: Uint8Array;
  readonly rawText: string;
};

/** Decrypt one v4 response blob and return its authenticated JSON object and response_salt. */
export function decryptE2eeV4Payload({
  ciphertext,
  replyKey,
  requestSharedSecret,
  requestNonce,
  endpointPath,
  outerStream,
  frameKind,
  chunkSeq,
  isFinal,
  field,
  expectedResponseSalt,
}: DecryptE2eeV4PayloadParams): DecryptedE2eeV4Payload {
  let blob: Buffer;
  try {
    blob = hexToBuffer(ciphertext, field);
  } catch (cause) {
    throw new VerificationError(
      { code: 'e2ee.decryption_failed', details: { field } },
      { cause },
    );
  }
  const nonceLen = symmetricNonceBytes(replyKey.signingAlgo);
  const headerLen = E2EE_V4_RESPONSE_SALT_BYTES + nonceLen;
  if (blob.length < headerLen + AUTH_TAG_BYTES) {
    throw decryptionFailed(field);
  }
  const responseSalt = new Uint8Array(
    blob.subarray(0, E2EE_V4_RESPONSE_SALT_BYTES),
  );
  if (
    expectedResponseSalt !== undefined &&
    !constantTimeEqual(responseSalt, expectedResponseSalt)
  ) {
    throw decryptionFailed(field);
  }
  const nonce = blob.subarray(E2EE_V4_RESPONSE_SALT_BYTES, headerLen);
  const ciphertextWithTag = blob.subarray(headerLen);
  const responseKey = deriveE2eeV4ResponseKey({
    sharedSecret: requestSharedSecret,
    responseSalt,
    replyKey,
    requestNonce,
  });
  const associatedData = buildE2eeV4ResponseAad({
    replyKey,
    requestNonce,
    responseSalt,
    endpointPath,
    outerStream,
    frameKind,
    chunkSeq,
    isFinal,
  });
  const frame = decryptE2eeSymmetric({
    signingAlgo: replyKey.signingAlgo,
    key: responseKey,
    nonce,
    ciphertextWithTag,
    associatedData,
    field,
  });
  const innerBytes = decodeE2eeV4ResponseFrame(frame, field);
  let rawText: string;
  let parsed: unknown;
  try {
    rawText = new TextDecoder('utf-8', { fatal: true }).decode(innerBytes);
    parsed = JSON.parse(rawText);
  } catch (cause) {
    throw new VerificationError(
      { code: 'e2ee.decryption_failed', details: { field } },
      { cause },
    );
  }
  const obj = asJsonObject(parsed);
  if (obj === undefined) {
    throw decryptionFailed(field);
  }
  return { payload: obj, responseSalt, rawText };
}

export type E2eeV4ResponseContext = {
  readonly replyKey: E2eeModelKey;
  readonly requestSharedSecret: Uint8Array;
  readonly requestNonce: Uint8Array;
  readonly endpointPath: string;
};

export type DecryptE2eeV4ResponseParams = E2eeV4ResponseContext & {
  readonly body: SecureChatJsonObject;
};

export type DecryptedE2eeV4ResponseRaw = {
  readonly payload: SecureChatJsonObject;
  readonly rawText: string;
};

/**
 * Decrypt a non-streaming E2EE v4 JSON response, returning both the validated
 * object and the exact authenticated UTF-8 JSON text so callers can preserve
 * large JSON numbers losslessly.
 */
export function decryptE2eeV4ResponseRaw({
  body,
  replyKey,
  requestSharedSecret,
  requestNonce,
  endpointPath,
}: DecryptE2eeV4ResponseParams): DecryptedE2eeV4ResponseRaw {
  validateV4OuterEnvelope(body, ['encrypted_response'], false);
  const ciphertext = body.encrypted_response;
  if (typeof ciphertext !== 'string' || ciphertext.length === 0) {
    throw decryptionFailed('encrypted_response');
  }
  const { payload, rawText } = decryptE2eeV4Payload({
    ciphertext,
    replyKey,
    requestSharedSecret,
    requestNonce,
    endpointPath,
    outerStream: false,
    frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
    chunkSeq: 0,
    isFinal: true,
    field: 'encrypted_response',
  });
  if (body.id !== undefined && body.id !== null) {
    if (typeof payload.id !== 'string' || payload.id !== body.id) {
      throw decryptionFailed('id');
    }
  }
  return { payload, rawText };
}

/**
 * Decrypt a non-streaming E2EE v4 JSON response.
 *
 * Returns exclusively the authenticated inner JSON payload without merging any
 * untrusted outer envelope fields.
 */
export function decryptE2eeV4Response(
  params: DecryptE2eeV4ResponseParams,
): SecureChatJsonObject {
  return decryptE2eeV4ResponseRaw(params).payload;
}

function formatSseDataRecord(rawText: string): string {
  if (!rawText.includes('\n') && !rawText.includes('\r')) {
    return `data: ${rawText}\n\n`;
  }
  const lines = rawText.split(/\r\n|\r|\n/);
  return `${lines.map((line) => `data: ${line}`).join('\n')}\n\n`;
}

export type CreateE2eeV4SseTransformParams = E2eeV4ResponseContext;

const streamFrames = {
  encrypted_event: E2EE_V4_FRAME_KIND_STREAM_EVENT,
  encrypted_end: E2EE_V4_FRAME_KIND_STREAM_END,
  encrypted_abort: E2EE_V4_FRAME_KIND_STREAM_ABORT,
} as const;
type StreamField = keyof typeof streamFrames;
const streamFields = Object.keys(streamFrames) as StreamField[];

function requireTerminalCount(
  { payload, rawText }: DecryptedE2eeV4Payload,
  field: 'encrypted_end' | 'encrypted_abort',
  expected: number,
) {
  const length = field === 'encrypted_end' ? 1 : 2;
  if (Object.keys(payload).length !== length) throw decryptionFailed(field);
  const count = payload.chunk_count;
  if (count !== expected || !Number.isSafeInteger(count))
    throw decryptionFailed(field);
  if (
    !isExactNonNegativeIntToken(findJsonNumberToken(rawText, 'chunk_count', 1))
  ) {
    throw decryptionFailed(field);
  }
}

function streamAbort(error: SecureChatJsonObject, rawText: string) {
  const { message, type, code } = error;
  if (typeof message !== 'string' || !message)
    throw decryptionFailed('encrypted_abort');
  if (typeof type !== 'string' || !type)
    throw decryptionFailed('encrypted_abort');
  return new ApiError({
    code: 'api.stream_aborted',
    details: {
      providerErrorType: type,
      providerErrorCode: providerCode(code, rawText),
      providerMessage: message,
    },
  });
}

function providerCode(code: unknown, rawText: string) {
  if (code === null) return '';
  if (typeof code === 'string') return code;
  if (!Number.isSafeInteger(code)) throw decryptionFailed('encrypted_abort');
  if (!isExactSignedIntToken(findJsonNumberToken(rawText, 'code', 2)))
    throw decryptionFailed('encrypted_abort');
  return String(code);
}

function parseStreamEnvelope(data: string) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch (cause) {
    throw new VerificationError(
      { code: 'e2ee.decryption_failed', details: { field: 'sse_chunk' } },
      { cause },
    );
  }
  const obj = asJsonObject(parsed);
  if (!obj) throw decryptionFailed('sse_chunk');
  validateV4OuterEnvelope(obj, streamFields, true);
  const fields = streamFields.filter((field) => Object.hasOwn(obj, field));
  if (fields.length !== 1) throw decryptionFailed('sse_chunk');
  const field = fields[0];
  return { field, ciphertext: obj[field], id: obj.id };
}

class V4StreamDecoder {
  private phase: 'events' | 'ended' | 'done' = 'events';
  private chunkSeq = 0;
  private responseSalt?: Uint8Array;
  private streamId?: string;

  constructor(private readonly context: E2eeV4ResponseContext) {}

  processRecord(record: string) {
    if (this.phase === 'done') {
      if (record.trim() === '') return;
      throw decryptionFailed('sse_trailing_data');
    }
    const { event, data } = parseSseFields(record);
    if (event === 'error') throw decryptionFailed('sse_unauthenticated_error');
    // Ignore comments and keep-alives, but reject an empty data field.
    if (data === undefined) return;
    if (data === '') throw decryptionFailed('sse_chunk');
    if (data === '[DONE]') {
      if (this.phase !== 'ended') throw decryptionFailed('encrypted_end');
      this.phase = 'done';
      return;
    }

    const { field, ciphertext, id } = parseStreamEnvelope(data);
    if (this.phase === 'ended') throw decryptionFailed('encrypted_end');
    const frame = this.decryptFrame(field, ciphertext);
    if (field === 'encrypted_event') return this.acceptEvent(frame, id);
    this.acceptTerminal(frame, field, id);
  }

  private decryptFrame(field: StreamField, ciphertext: unknown) {
    if (typeof ciphertext !== 'string' || !ciphertext)
      throw decryptionFailed(field);
    const frame = decryptE2eeV4Payload({
      ...this.context,
      ciphertext,
      outerStream: true,
      frameKind: streamFrames[field],
      chunkSeq: this.chunkSeq,
      isFinal: field !== 'encrypted_event',
      field,
      expectedResponseSalt: this.responseSalt,
    });
    this.responseSalt ??= frame.responseSalt;
    return frame;
  }

  private acceptEvent(
    { payload, rawText }: DecryptedE2eeV4Payload,
    outerId: unknown,
  ) {
    const { id } = payload;
    if (id != null) {
      if (typeof id !== 'string' || !id) throw decryptionFailed('id');
      if (this.streamId !== undefined && this.streamId !== id)
        throw decryptionFailed('id');
      this.streamId = id;
    }
    if (outerId != null && outerId !== id) throw decryptionFailed('id');
    this.chunkSeq++;
    return formatSseDataRecord(rawText);
  }

  private acceptTerminal(
    frame: DecryptedE2eeV4Payload,
    field: 'encrypted_end' | 'encrypted_abort',
    outerId: unknown,
  ) {
    requireTerminalCount(frame, field, this.chunkSeq);
    const error = asJsonObject(frame.payload.error);
    if (field === 'encrypted_abort' && !error) throw decryptionFailed(field);
    if (
      outerId != null &&
      this.streamId !== undefined &&
      outerId !== this.streamId
    )
      throw decryptionFailed('id');
    if (error) throw streamAbort(error, frame.rawText);
    this.phase = 'ended';
  }

  // Delay [DONE] until EOF so trailing data fails before completion is visible.
  finish() {
    if (this.phase !== 'done') throw decryptionFailed('encrypted_end');
    return 'data: [DONE]\n\n';
  }
}

/** Buffer incomplete UTF-8 and SSE records before decoding each v4 frame. */
export function createE2eeV4SseTransform({
  replyKey,
  requestSharedSecret,
  requestNonce,
  endpointPath,
}: CreateE2eeV4SseTransformParams): TransformStream<Uint8Array, Uint8Array> {
  const stream = new V4StreamDecoder({
    replyKey,
    requestSharedSecret,
    requestNonce,
    endpointPath,
  });
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const encoder = new TextEncoder();
  let pending: Uint8Array | undefined;
  let text = '';
  let streamError: Error | undefined;

  function emit(
    controller: TransformStreamDefaultController<Uint8Array>,
    record: string,
  ) {
    const rendered = stream.processRecord(record);
    if (rendered !== undefined) controller.enqueue(encoder.encode(rendered));
  }

  function consume(
    controller: TransformStreamDefaultController<Uint8Array>,
    chunk: Uint8Array,
  ) {
    try {
      // A bad record must not discard authenticated events in the same chunk.
      const bytes = pending ? concatChunks([pending, chunk]) : chunk;
      let decoded = pending?.length ?? 0;
      const { records, pendingStart } = sseRecordRanges(bytes);
      for (const { end } of records) {
        text += decoder.decode(bytes.subarray(decoded, end), { stream: true });
        emit(controller, text);
        text = '';
        decoded = end;
      }
      text += decoder.decode(bytes.subarray(decoded), { stream: true });
      pending =
        pendingStart < bytes.length ? bytes.subarray(pendingStart) : undefined;
    } catch (cause) {
      streamError = asSseError(cause);
      controller.terminate();
    }
  }

  const transform = new TransformStream<Uint8Array, Uint8Array>({
    transform: (chunk, controller) => consume(controller, chunk),
    flush(controller) {
      try {
        text += decoder.decode();
        if (text) emit(controller, text);
        controller.enqueue(encoder.encode(stream.finish()));
      } catch (cause) {
        streamError = asSseError(cause);
      }
    },
  });
  return {
    readable: drainSseRecords(transform.readable, () => streamError),
    writable: transform.writable,
  };
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function asJsonObject(value: unknown): SecureChatJsonObject | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  return value as SecureChatJsonObject;
}

function asSseError(cause: unknown): ApiError | VerificationError | Error {
  if (isApiError(cause) || isVerificationError(cause)) {
    return cause;
  }
  return new ApiError(
    {
      code: 'api.invalid_response',
      details: {
        path: 'Chat Completions SSE response',
        expected: 'valid UTF-8 server-sent events',
        actual: 'invalid stream encoding',
      },
    },
    { cause },
  );
}
