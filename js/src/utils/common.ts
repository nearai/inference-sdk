import { Buffer } from 'buffer';
import { inputError } from './errors';

export function parseJsonBytes(bytes: Uint8Array | ArrayBuffer): unknown {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
}

type RequireByteLengthParams = {
  value: string;
  byteLength: number;
  label: string;
};

export function validateVerifierUrl(
  url: string,
  field: string,
  kind: 'base' | 'endpoint' = 'base',
): void {
  // Browsers can use a same-origin proxy path for vendor requests.
  const relative = /^(?:\.\.?\/|\/(?!\/))/.test(url);
  const parsed = relative ? undefined : URL.parse(url);
  if (
    /[\p{Cc}\s\\]/u.test(url) ||
    (!relative &&
      (!parsed ||
        !/^https?:\/\/[^/]/i.test(url) ||
        /^https?:\/\/[^/?#]*@/i.test(url)))
  ) {
    throw inputError({ field, reason: 'invalid_url' });
  }
  if (url.includes('#') || (kind === 'base' && url.includes('?'))) {
    throw inputError({
      field,
      reason: 'invalid_url',
      details: {
        expected:
          kind === 'base'
            ? 'a URL without a query or fragment'
            : 'a URL without a fragment',
      },
    });
  }
}

export function hexToBuffer(hex: string, field = 'hex'): Buffer {
  const normalized = trimHexPrefix(hex);
  if (
    normalized.length === 0 ||
    normalized.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(normalized)
  ) {
    throw inputError({ field, reason: 'invalid_hex' });
  }
  return Buffer.from(normalized, 'hex');
}

export function trimHexPrefix(hex: string): string {
  if (hex.startsWith('0x') || hex.startsWith('0X')) {
    return hex.slice(2);
  }
  return hex;
}

export function requireByteLength({
  value,
  byteLength,
  label,
}: RequireByteLengthParams): Buffer {
  const bytes = hexToBuffer(value, label);
  if (bytes.length !== byteLength) {
    throw inputError({
      field: label,
      reason: 'wrong_length',
      details: {
        expectedBytes: byteLength,
        actualBytes: bytes.length,
      },
    });
  }
  return bytes;
}

export async function digest(
  algorithm: 'SHA-256' | 'SHA-384',
  value: Uint8Array,
): Promise<Buffer> {
  const bytes = value.buffer.slice(
    value.byteOffset,
    value.byteOffset + value.byteLength,
  ) as ArrayBuffer;
  return Buffer.from(await globalThis.crypto.subtle.digest(algorithm, bytes));
}

export async function sha256(value: Uint8Array): Promise<Buffer> {
  return digest('SHA-256', value);
}

export async function sha384(value: Uint8Array): Promise<Buffer> {
  return digest('SHA-384', value);
}

export function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function generateNonce(): string {
  const nonce = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonce);
  return Buffer.from(nonce).toString('hex');
}

export function concatChunks(chunks: readonly Uint8Array[]): Uint8Array {
  const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}
