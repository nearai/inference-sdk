import { Buffer } from 'buffer';
import { decryptionFailed } from '../../utils/errors';

export const E2EE_V4_REQUEST_MIN_PAD_BLOCK = 256;
export const E2EE_V4_RESPONSE_MIN_PAD_BLOCK = 64;
export const E2EE_V4_REQUEST_NONCE_BYTES = 16;

const REQUEST_FRAME_VERSION = 4;
const REQUEST_FRAME_HEADER_BYTES = 1 + 8 + E2EE_V4_REQUEST_NONCE_BYTES + 4;
const RESPONSE_FRAME_HEADER_BYTES = 4;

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
  out.writeUInt32BE(innerJsonBytes.length, REQUEST_FRAME_HEADER_BYTES - 4);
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
  const requestNonce = new Uint8Array(
    frame.subarray(9, REQUEST_FRAME_HEADER_BYTES - 4),
  );
  const innerJsonBytes = readPayload(
    buf,
    REQUEST_FRAME_HEADER_BYTES,
    E2EE_V4_REQUEST_MIN_PAD_BLOCK,
    'encrypted_request',
  );
  return { clientUnixSecs, requestNonce, innerJsonBytes };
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
  return readPayload(
    buf,
    RESPONSE_FRAME_HEADER_BYTES,
    E2EE_V4_RESPONSE_MIN_PAD_BLOCK,
    field,
  );
}

// Both frame headers end in a four-byte length followed by JSON and zero padding.
function readPayload(
  frame: Buffer,
  headerBytes: number,
  minBlock: number,
  field: string,
) {
  const length = frame.readUInt32BE(headerBytes - 4);
  const end = headerBytes + length;
  if (
    !length ||
    end > frame.length ||
    frame.length !== paddedFrameLen(end, minBlock)
  ) {
    throw decryptionFailed(field);
  }
  let padNonZero = 0;
  for (let i = end; i < frame.length; i += 1) {
    padNonZero |= frame[i] ?? 0;
  }
  if (padNonZero !== 0) throw decryptionFailed(field);
  return new Uint8Array(frame.subarray(headerBytes, end));
}
