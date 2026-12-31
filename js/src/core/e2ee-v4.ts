import { Buffer } from 'buffer';
import nacl from 'tweetnacl';
import type { ClassicalE2eeModelKey, E2eeV4EndpointPath } from '../types/e2ee';
import type { SecureChatJsonObject } from '../types/inference-client';
import { hexToBuffer, utf8 } from '../utils/common';
import {
  ApiError,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../utils/errors';
import {
  getSseData,
  getSseEvent,
  splitSseLines,
  takeCompleteSseRecords,
} from '../utils/sse';
import {
  canonicalE2eePublicKey,
  decryptE2eeSymmetric,
  deriveHkdfSha256,
  type E2eeClientKeyPair,
  encryptE2eeBytesWithSharedSecret,
  encryptE2eeSymmetric,
  symmetricNonceBytes,
} from './e2ee';

export const E2EE_V4_REQUEST_DOMAIN = 'nearai-e2ee-request-v4';
export const E2EE_V4_RESPONSE_KEY_DOMAIN = 'nearai-e2ee-response-key-v4';
export const E2EE_V4_RESPONSE_DOMAIN = 'nearai-e2ee-response-v4';
export const E2EE_V4_REQUEST_MIN_PAD_BLOCK = 256;
export const E2EE_V4_RESPONSE_MIN_PAD_BLOCK = 64;
export const E2EE_V4_REQUEST_NONCE_BYTES = 16;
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

const REQUEST_FRAME_VERSION = 4;
const REQUEST_FRAME_HEADER_BYTES = 1 + 8 + E2EE_V4_REQUEST_NONCE_BYTES + 4;
const RESPONSE_FRAME_HEADER_BYTES = 4;
const AUTH_TAG_BYTES = 16;
const SHARED_SECRET_BYTES = 32;

export const STREAM_ENDPOINTS = new Set<string>([
  '/v1/chat/completions',
  '/v1/completions',
]);

const ALLOWED_OUTER_METADATA_KEYS = new Set<string>([
  'id',
  'object',
  'created',
  'model',
  'service_tier',
  'usage',
]);

export function validateV4OuterEnvelope(
  obj: SecureChatJsonObject,
  allowedCiphertextKeys: readonly string[],
  isSse: boolean,
): void {
  for (const key of Object.keys(obj)) {
    if (allowedCiphertextKeys.includes(key)) {
      continue;
    }
    if (!ALLOWED_OUTER_METADATA_KEYS.has(key)) {
      throw decryptionFailed(
        isSse && key === 'error' ? 'sse_unauthenticated_error' : key,
      );
    }
    const val = obj[key];
    if (val === null || val === undefined) {
      continue;
    }
    switch (key) {
      case 'id':
        if (typeof val !== 'string' || val.length === 0) {
          throw decryptionFailed('id');
        }
        break;
      case 'object':
      case 'model':
      case 'service_tier':
        if (typeof val !== 'string') {
          throw decryptionFailed(key);
        }
        break;
      case 'created':
        if (typeof val !== 'number' || !Number.isSafeInteger(val)) {
          throw decryptionFailed('created');
        }
        break;
      case 'usage':
        if (asJsonObject(val) === undefined) {
          throw decryptionFailed('usage');
        }
        break;
      default:
        throw decryptionFailed(key);
    }
  }
}

/**
 * Extract the exact raw JSON number token for a key inside an object string at
 * nesting depth `targetDepth` (depth 1 = top-level keys, depth 2 = nested object
 * keys) without being confused by quoted string values.
 */
function findJsonNumberToken(
  rawJson: string,
  key: string,
  targetDepth: number,
): string | undefined {
  let depth = 0;
  let i = 0;
  const len = rawJson.length;
  const skipWs = (): void => {
    while (i < len && /\s/.test(rawJson[i] ?? '')) i += 1;
  };
  const readString = (): string => {
    // Assumes rawJson[i] === '"'
    i += 1;
    let out = '';
    while (i < len) {
      const ch = rawJson[i] ?? '';
      if (ch === '\\') {
        out += rawJson.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (ch === '"') {
        i += 1;
        return out;
      }
      out += ch;
      i += 1;
    }
    return out;
  };
  while (i < len) {
    skipWs();
    if (i >= len) break;
    const ch = rawJson[i] ?? '';
    if (ch === '{') {
      depth += 1;
      i += 1;
    } else if (ch === '}') {
      depth -= 1;
      i += 1;
    } else if (ch === '"') {
      const str = readString();
      skipWs();
      if (rawJson[i] === ':') {
        i += 1;
        skipWs();
        if (depth === targetDepth && str === key) {
          const start = i;
          while (i < len && !/[\s,}\]]/.test(rawJson[i] ?? '')) i += 1;
          return rawJson.slice(start, i);
        }
      }
    } else {
      i += 1;
    }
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

/** Compute the monotonic Padme bucket size for `length`. */
export function padmeLen(length: number): number {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError('padmeLen requires a non-negative integer');
  }
  if (length <= 1) return length;
  const e = Math.floor(Math.log2(length));
  const s = Math.floor(Math.log2(e)) + 1;
  const z = e - s;
  if (z <= 0) return length;
  const step = 2 ** z;
  return Math.ceil(length / step) * step;
}

/** Round `unpaddedLen` up to a Padme bucket aligned to `minBlock`. */
export function paddedFrameLen(unpaddedLen: number, minBlock: number): number {
  const padded = Math.max(padmeLen(unpaddedLen), minBlock);
  return Math.ceil(padded / minBlock) * minBlock;
}

export type BuildE2eeV4RequestAadParams = {
  readonly replyKey: ClassicalE2eeModelKey;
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
  readonly replyKey: ClassicalE2eeModelKey;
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
  readonly replyKey: ClassicalE2eeModelKey;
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

export type EncodeE2eeV4RequestFrameParams = {
  readonly clientUnixSecs: number | bigint;
  readonly requestNonce: Uint8Array;
  readonly innerJsonBytes: Uint8Array;
};

/** Encode and Padme-pad a v4 request plaintext frame. */
export function encodeE2eeV4RequestFrame({
  clientUnixSecs,
  requestNonce,
  innerJsonBytes,
}: EncodeE2eeV4RequestFrameParams): Uint8Array {
  if (requestNonce.length !== E2EE_V4_REQUEST_NONCE_BYTES) {
    throw new RangeError('requestNonce must be 16 bytes');
  }
  const unpaddedLen = REQUEST_FRAME_HEADER_BYTES + innerJsonBytes.length;
  const targetLen = paddedFrameLen(unpaddedLen, E2EE_V4_REQUEST_MIN_PAD_BLOCK);
  const out = Buffer.alloc(targetLen, 0);
  out[0] = REQUEST_FRAME_VERSION;
  out.writeBigUInt64BE(BigInt(clientUnixSecs), 1);
  out.set(requestNonce, 9);
  out.writeUInt32BE(innerJsonBytes.length, 25);
  out.set(innerJsonBytes, REQUEST_FRAME_HEADER_BYTES);
  return new Uint8Array(out);
}

export type DecodedE2eeV4RequestFrame = {
  readonly clientUnixSecs: bigint;
  readonly requestNonce: Uint8Array;
  readonly innerJsonBytes: Uint8Array;
};

/** Decode and strictly validate a v4 request plaintext frame (including canonical Padme length). */
export function decodeE2eeV4RequestFrame(
  frame: Uint8Array,
): DecodedE2eeV4RequestFrame {
  if (frame.length < REQUEST_FRAME_HEADER_BYTES) {
    throw decryptionFailed('encrypted_request');
  }
  if (frame[0] !== REQUEST_FRAME_VERSION) {
    throw decryptionFailed('encrypted_request');
  }
  const buf = Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength);
  const clientUnixSecs = buf.readBigUInt64BE(1);
  const requestNonce = new Uint8Array(frame.subarray(9, 25));
  const innerLen = buf.readUInt32BE(25);
  const payloadEnd = REQUEST_FRAME_HEADER_BYTES + innerLen;
  if (
    innerLen === 0 ||
    payloadEnd > frame.length ||
    frame.length !== paddedFrameLen(payloadEnd, E2EE_V4_REQUEST_MIN_PAD_BLOCK)
  ) {
    throw decryptionFailed('encrypted_request');
  }
  let padNonZero = 0;
  for (let i = payloadEnd; i < frame.length; i += 1) {
    padNonZero |= frame[i] ?? 0;
  }
  if (padNonZero !== 0) {
    throw decryptionFailed('encrypted_request');
  }
  return {
    clientUnixSecs,
    requestNonce,
    innerJsonBytes: new Uint8Array(
      frame.subarray(REQUEST_FRAME_HEADER_BYTES, payloadEnd),
    ),
  };
}

/** Encode and Padme-pad a v4 response plaintext frame. */
export function encodeE2eeV4ResponseFrame(
  innerJsonBytes: Uint8Array,
): Uint8Array {
  const unpaddedLen = RESPONSE_FRAME_HEADER_BYTES + innerJsonBytes.length;
  const targetLen = paddedFrameLen(unpaddedLen, E2EE_V4_RESPONSE_MIN_PAD_BLOCK);
  const out = Buffer.alloc(targetLen, 0);
  out.writeUInt32BE(innerJsonBytes.length, 0);
  out.set(innerJsonBytes, RESPONSE_FRAME_HEADER_BYTES);
  return new Uint8Array(out);
}

/** Decode and strictly validate a v4 response plaintext frame (including canonical Padme length). */
export function decodeE2eeV4ResponseFrame(
  frame: Uint8Array,
  field: string,
): Uint8Array {
  if (frame.length < RESPONSE_FRAME_HEADER_BYTES) {
    throw decryptionFailed(field);
  }
  const buf = Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength);
  const innerLen = buf.readUInt32BE(0);
  const payloadEnd = RESPONSE_FRAME_HEADER_BYTES + innerLen;
  if (
    innerLen === 0 ||
    payloadEnd > frame.length ||
    frame.length !== paddedFrameLen(payloadEnd, E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
  ) {
    throw decryptionFailed(field);
  }
  let padNonZero = 0;
  for (let i = payloadEnd; i < frame.length; i += 1) {
    padNonZero |= frame[i] ?? 0;
  }
  if (padNonZero !== 0) {
    throw decryptionFailed(field);
  }
  return new Uint8Array(
    frame.subarray(RESPONSE_FRAME_HEADER_BYTES, payloadEnd),
  );
}

export type EncryptE2eeV4RequestParams = {
  readonly body: SecureChatJsonObject;
  readonly rawBodyBytes?: Uint8Array;
  readonly endpointPath: E2eeV4EndpointPath;
  readonly modelKey: ClassicalE2eeModelKey;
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
  readonly replyKey: ClassicalE2eeModelKey;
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
  readonly replyKey: ClassicalE2eeModelKey;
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

export type DecryptE2eeV4ResponseParams = {
  readonly body: SecureChatJsonObject;
  readonly replyKey: ClassicalE2eeModelKey;
  readonly requestSharedSecret: Uint8Array;
  readonly requestNonce: Uint8Array;
  readonly endpointPath: string;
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

export type CreateE2eeV4SseTransformParams = {
  readonly replyKey: ClassicalE2eeModelKey;
  readonly requestSharedSecret: Uint8Array;
  readonly requestNonce: Uint8Array;
  readonly endpointPath: string;
};

/**
 * Create a streaming SSE TransformStream that decrypts E2EE v4
 * `encrypted_event`, `encrypted_end`, and `encrypted_abort` frames in monotonic
 * `chunk_seq` order with a pinned `response_salt`.
 */
export function createE2eeV4SseTransform({
  replyKey,
  requestSharedSecret,
  requestNonce,
  endpointPath,
}: CreateE2eeV4SseTransformParams): TransformStream<Uint8Array, Uint8Array> {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const encoder = new TextEncoder();
  let pending = '';
  let chunkSeq = 0;
  let pinnedResponseSalt: Uint8Array | undefined;
  let streamId: string | undefined;
  let endSeen = false;
  let doneSeen = false;

  const processRecord = (record: string): string | null => {
    if (doneSeen) {
      if (record.trim() === '') return null;
      throw decryptionFailed('sse_trailing_data');
    }
    const eventName = getSseEvent(record);
    if (eventName === 'error') {
      throw decryptionFailed('sse_unauthenticated_error');
    }
    const lines = splitSseLines(record);
    const dataLines = lines.filter(
      (line) => getSseData(line.content) !== undefined,
    );
    if (dataLines.length === 0) {
      // Drop unauthenticated SSE comments/keep-alives without forwarding them.
      return null;
    }
    const data = dataLines
      .map((line) => getSseData(line.content) ?? '')
      .join('\n');
    if (data === '') {
      throw decryptionFailed('sse_chunk');
    }
    if (data === '[DONE]') {
      if (!endSeen) {
        throw decryptionFailed('encrypted_end');
      }
      // Hold `[DONE]` until EOF so any trailing non-whitespace data fails
      // before the consumer observes stream completion.
      doneSeen = true;
      return null;
    }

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
    if (obj === undefined) {
      throw decryptionFailed('sse_chunk');
    }
    validateV4OuterEnvelope(
      obj,
      ['encrypted_event', 'encrypted_end', 'encrypted_abort'],
      true,
    );

    const hasEvent = Object.hasOwn(obj, 'encrypted_event');
    const hasEnd = Object.hasOwn(obj, 'encrypted_end');
    const hasAbort = Object.hasOwn(obj, 'encrypted_abort');
    const presentCount = Number(hasEvent) + Number(hasEnd) + Number(hasAbort);
    if (presentCount !== 1) {
      throw decryptionFailed('sse_chunk');
    }
    if (endSeen) {
      throw decryptionFailed('encrypted_end');
    }

    if (hasEvent) {
      const ciphertext = obj.encrypted_event;
      if (typeof ciphertext !== 'string' || ciphertext.length === 0) {
        throw decryptionFailed('encrypted_event');
      }
      const { payload, responseSalt, rawText } = decryptE2eeV4Payload({
        ciphertext,
        replyKey,
        requestSharedSecret,
        requestNonce,
        endpointPath,
        outerStream: true,
        frameKind: E2EE_V4_FRAME_KIND_STREAM_EVENT,
        chunkSeq,
        isFinal: false,
        field: 'encrypted_event',
        expectedResponseSalt: pinnedResponseSalt,
      });
      pinnedResponseSalt ??= responseSalt;
      if (payload.id !== undefined && payload.id !== null) {
        if (typeof payload.id !== 'string' || payload.id.length === 0) {
          throw decryptionFailed('id');
        }
        if (streamId !== undefined && streamId !== payload.id) {
          throw decryptionFailed('id');
        }
        streamId = payload.id;
      }
      if (obj.id !== undefined && obj.id !== null) {
        if (typeof payload.id !== 'string' || payload.id !== obj.id) {
          throw decryptionFailed('id');
        }
      }
      chunkSeq += 1;
      return formatSseDataRecord(rawText);
    }

    if (hasEnd) {
      const ciphertext = obj.encrypted_end;
      if (typeof ciphertext !== 'string' || ciphertext.length === 0) {
        throw decryptionFailed('encrypted_end');
      }
      const { payload, responseSalt, rawText } = decryptE2eeV4Payload({
        ciphertext,
        replyKey,
        requestSharedSecret,
        requestNonce,
        endpointPath,
        outerStream: true,
        frameKind: E2EE_V4_FRAME_KIND_STREAM_END,
        chunkSeq,
        isFinal: true,
        field: 'encrypted_end',
        expectedResponseSalt: pinnedResponseSalt,
      });
      pinnedResponseSalt ??= responseSalt;
      const keys = Object.keys(payload);
      if (
        keys.length !== 1 ||
        keys[0] !== 'chunk_count' ||
        typeof payload.chunk_count !== 'number' ||
        !Number.isSafeInteger(payload.chunk_count) ||
        payload.chunk_count !== chunkSeq ||
        !isExactNonNegativeIntToken(
          findJsonNumberToken(rawText, 'chunk_count', 1),
        )
      ) {
        throw decryptionFailed('encrypted_end');
      }
      if (obj.id !== undefined && obj.id !== null) {
        if (streamId !== undefined && obj.id !== streamId) {
          throw decryptionFailed('id');
        }
      }
      endSeen = true;
      // Strip the synthetic terminal auth event from the OpenAI SDK stream.
      return null;
    }

    const ciphertext = obj.encrypted_abort;
    if (typeof ciphertext !== 'string' || ciphertext.length === 0) {
      throw decryptionFailed('encrypted_abort');
    }
    const { payload, responseSalt, rawText } = decryptE2eeV4Payload({
      ciphertext,
      replyKey,
      requestSharedSecret,
      requestNonce,
      endpointPath,
      outerStream: true,
      frameKind: E2EE_V4_FRAME_KIND_STREAM_ABORT,
      chunkSeq,
      isFinal: true,
      field: 'encrypted_abort',
      expectedResponseSalt: pinnedResponseSalt,
    });
    pinnedResponseSalt ??= responseSalt;
    const keys = Object.keys(payload);
    const errorObj = asJsonObject(payload.error);
    if (
      keys.length !== 2 ||
      typeof payload.chunk_count !== 'number' ||
      !Number.isSafeInteger(payload.chunk_count) ||
      payload.chunk_count !== chunkSeq ||
      !isExactNonNegativeIntToken(
        findJsonNumberToken(rawText, 'chunk_count', 1),
      ) ||
      errorObj === undefined
    ) {
      throw decryptionFailed('encrypted_abort');
    }
    if (obj.id !== undefined && obj.id !== null) {
      if (streamId !== undefined && obj.id !== streamId) {
        throw decryptionFailed('id');
      }
    }
    if (
      typeof errorObj.message !== 'string' ||
      errorObj.message.length === 0 ||
      typeof errorObj.type !== 'string' ||
      errorObj.type.length === 0 ||
      !Object.hasOwn(errorObj, 'code')
    ) {
      throw decryptionFailed('encrypted_abort');
    }
    let providerErrorCode: string;
    if (errorObj.code === null) {
      providerErrorCode = '';
    } else if (typeof errorObj.code === 'string') {
      providerErrorCode = errorObj.code;
    } else if (
      typeof errorObj.code === 'number' &&
      Number.isSafeInteger(errorObj.code) &&
      isExactSignedIntToken(findJsonNumberToken(rawText, 'code', 2))
    ) {
      providerErrorCode = String(errorObj.code);
    } else {
      throw decryptionFailed('encrypted_abort');
    }
    throw new ApiError({
      code: 'api.stream_aborted',
      details: {
        providerErrorType: errorObj.type,
        providerErrorCode,
        providerMessage: errorObj.message,
      },
    });
  };

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      try {
        pending += decoder.decode(chunk, { stream: true });
        const { records, pending: rest } = takeCompleteSseRecords(pending);
        pending = rest;
        for (const { value } of records) {
          const rendered = processRecord(value);
          if (rendered !== null) {
            controller.enqueue(encoder.encode(rendered));
          }
        }
      } catch (cause) {
        controller.error(asSseError(cause));
      }
    },
    flush(controller) {
      try {
        pending += decoder.decode();
        const { records, pending: rest } = takeCompleteSseRecords(
          pending,
          true,
        );
        for (const { value } of records) {
          const rendered = processRecord(value);
          if (rendered !== null) {
            controller.enqueue(encoder.encode(rendered));
          }
        }
        if (rest.length > 0) {
          const rendered = processRecord(rest);
          if (rendered !== null) {
            controller.enqueue(encoder.encode(rendered));
          }
        }
        if (!endSeen || !doneSeen) {
          throw decryptionFailed('encrypted_end');
        }
        controller.enqueue(encoder.encode('data: [DONE]\n\n'));
      } catch (cause) {
        controller.error(asSseError(cause));
      }
    },
  });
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

function decryptionFailed(field: string): VerificationError {
  return new VerificationError({
    code: 'e2ee.decryption_failed',
    details: { field },
  });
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
