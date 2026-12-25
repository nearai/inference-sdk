import type { JsonObject } from '../../types/shared';
import { decryptionFailed } from '../../utils/errors';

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

export const E2EE_V4_SUPPORTED_ENDPOINTS = [
  '/v1/chat/completions',
  '/v1/completions',
  '/v1/embeddings',
  '/v1/images/generations',
] as const;

export function supportsPqEndpoint(path: string) {
  return (
    path !== '/v1/completions' &&
    E2EE_V4_SUPPORTED_ENDPOINTS.some((endpoint) => endpoint === path)
  );
}

export const STREAM_ENDPOINTS = new Set<string>([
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

export function validateV4OuterEnvelope(
  obj: JsonObject,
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
export type V4Frame = {
  readonly ciphertext: string;
  readonly outerStream: boolean;
  readonly frameKind: E2eeV4FrameKind;
  readonly chunkSeq: number | bigint;
  readonly isFinal: boolean;
  readonly field: string;
  readonly expectedResponseSalt?: Uint8Array | undefined;
};

export type DecryptedE2eeV4Payload = {
  readonly payload: JsonObject;
  readonly responseSalt: Uint8Array;
  readonly rawText: string;
};

export type OpenV4Frame = (
  frame: V4Frame,
) => DecryptedE2eeV4Payload | Promise<DecryptedE2eeV4Payload>;

export async function openV4Response(open: OpenV4Frame, body: JsonObject) {
  validateV4OuterEnvelope(body, ['encrypted_response'], false);
  const ciphertext = body.encrypted_response;
  if (typeof ciphertext !== 'string' || !ciphertext)
    throw decryptionFailed('encrypted_response');
  const result = await open({
    ciphertext,
    outerStream: false,
    frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
    chunkSeq: 0,
    isFinal: true,
    field: 'encrypted_response',
  });
  if (body.id != null && result.payload.id !== body.id)
    throw decryptionFailed('id');
  return result;
}

export function asJsonObject(value: unknown): JsonObject | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  return value as JsonObject;
}
