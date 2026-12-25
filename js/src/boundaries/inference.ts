import * as v from 'valibot';
import { InferenceRequestSchema } from '../schemas/inference';
import type { InferenceRequestBody } from '../types/inference';
import { parseJsonBytes } from '../utils/common';
import { invalidInput } from '../utils/errors';

export type DecodedInferenceRequest = {
  body: InferenceRequestBody;
  rawBytes: Uint8Array;
  wireBytes: Uint8Array<ArrayBuffer>;
};

async function readRequestJson(request: Request) {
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
  request: Request,
): Promise<DecodedInferenceRequest> {
  const { wireBytes, rawBytes, value } = await readRequestJson(request);
  const parsed = v.safeParse(InferenceRequestSchema, value);
  if (!parsed.success)
    throw invalidInput({
      field: 'request body',
      reason: 'unsupported_value',
      expected: 'a JSON inference request with a string model',
    });
  return { wireBytes, rawBytes, body: parsed.output };
}
