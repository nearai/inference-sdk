import { Buffer } from 'buffer';
import nacl from 'tweetnacl';
import type { E2eeV4EndpointPath } from '../../types/e2ee';
import type { JsonObject } from '../../types/shared';
import { hexToBuffer, utf8 } from '../../utils/common';
import {
  ApiError,
  decryptionFailed,
  VerificationError,
} from '../../utils/errors';
import {
  canonicalReplyKey,
  decryptE2eeSymmetric,
  deriveHkdfSha256,
  type E2eeClientKeyPair,
  encryptE2eeBytesWithSharedSecret,
  encryptE2eeSymmetric,
  symmetricNonceBytes,
} from '../classical';
import type { ClassicalModelKey as ModelKey } from '../model-key';
import {
  decodeE2eeV4ResponseFrame,
  E2EE_V4_REQUEST_NONCE_BYTES,
  encodeE2eeV4RequestFrame,
  encodeE2eeV4ResponseFrame,
} from './frames';
import {
  asJsonObject,
  type DecryptedE2eeV4Payload,
  E2EE_V4_REQUEST_DOMAIN,
  E2EE_V4_RESPONSE_DOMAIN,
  E2EE_V4_RESPONSE_KEY_DOMAIN,
  E2EE_V4_RESPONSE_SALT_BYTES,
  type E2eeV4FrameKind,
  type OpenV4Frame,
  STREAM_ENDPOINTS,
  type V4Frame,
} from './protocol';

const AUTH_TAG_BYTES = 16;
const SHARED_SECRET_BYTES = 32;

export type BuildE2eeV4RequestAadParams = {
  readonly replyKey: ModelKey;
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
  const { suiteId, publicKey } = canonicalReplyKey(replyKey);
  return Buffer.concat([
    utf8(E2EE_V4_REQUEST_DOMAIN),
    Buffer.from([suiteId]),
    publicKey,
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
  readonly replyKey: ModelKey;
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
  const { suiteId, publicKey } = canonicalReplyKey(replyKey);
  const info = Buffer.concat([
    utf8(E2EE_V4_RESPONSE_KEY_DOMAIN),
    Buffer.from([suiteId]),
    publicKey,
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
  readonly replyKey: ModelKey;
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
  const { suiteId, publicKey } = canonicalReplyKey(replyKey);
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(BigInt(chunkSeq), 0);
  return Buffer.concat([
    utf8(E2EE_V4_RESPONSE_DOMAIN),
    Buffer.from([suiteId]),
    publicKey,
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
  readonly body: JsonObject;
  readonly rawBodyBytes?: Uint8Array;
  readonly endpointPath: E2eeV4EndpointPath;
  readonly modelKey: ModelKey;
  readonly clientKeyPair: E2eeClientKeyPair;
  readonly clientUnixSecs?: number | bigint;
  readonly requestNonce?: Uint8Array;
};

export type EncryptedE2eeV4Request = {
  readonly body: JsonObject;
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

  const envelope: JsonObject = supportsStream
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
  readonly payload: JsonObject;
  readonly rawPayloadBytes?: Uint8Array;
  readonly replyKey: ModelKey;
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

export type DecryptE2eeV4PayloadParams = E2eeV4ResponseContext & V4Frame;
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
  readonly replyKey: ModelKey;
  readonly requestSharedSecret: Uint8Array;
  readonly requestNonce: Uint8Array;
  readonly endpointPath: string;
};

export function createClassicalFrameOpener(
  context: E2eeV4ResponseContext,
): OpenV4Frame {
  return (frame) => decryptE2eeV4Payload({ ...context, ...frame });
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}
