import { createScanner } from 'jsonc-parser';
import type { JsonObject } from '../../types/shared';
import { concatChunks } from '../../utils/common';
import {
  ApiError,
  decryptionFailed,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../../utils/errors';
import {
  drainSseRecords,
  parseSseFields,
  sseRecordRanges,
} from '../../utils/sse';
import {
  asJsonObject,
  type DecryptedE2eeV4Payload,
  E2EE_V4_FRAME_KIND_STREAM_ABORT,
  E2EE_V4_FRAME_KIND_STREAM_END,
  E2EE_V4_FRAME_KIND_STREAM_EVENT,
  type OpenV4Frame,
  type V4Frame,
  validateV4OuterEnvelope,
} from './protocol';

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

function formatSseDataRecord(rawText: string): string {
  if (!rawText.includes('\n') && !rawText.includes('\r')) {
    return `data: ${rawText}\n\n`;
  }
  const lines = rawText.split(/\r\n|\r|\n/);
  return `${lines.map((line) => `data: ${line}`).join('\n')}\n\n`;
}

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

function streamAbort(error: JsonObject, rawText: string) {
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
  // Blank placeholders do not identify a stream. Only the decrypted event can do that.
  if (typeof obj.id === 'string' && !obj.id.trim()) delete obj.id;
  validateV4OuterEnvelope(obj, streamFields, true);
  const fields = streamFields.filter((field) => Object.hasOwn(obj, field));
  if (fields.length !== 1) throw decryptionFailed('sse_chunk');
  const field = fields[0];
  return { field, ciphertext: obj[field], id: obj.id };
}

class V4StreamDecoder {
  readonly #open: OpenV4Frame;
  #phase: 'events' | 'ended' | 'done' = 'events';
  #chunkSeq = 0;
  #responseSalt?: Uint8Array;
  #streamId?: string;

  constructor(open: OpenV4Frame) {
    this.#open = open;
  }

  async processRecord(record: string) {
    if (this.#phase === 'done') {
      if (record.trim() === '') return;
      throw decryptionFailed('sse_trailing_data');
    }
    const { event, data } = parseSseFields(record);
    if (event === 'error') throw decryptionFailed('sse_unauthenticated_error');
    // Ignore comments and keep-alives, but reject an empty data field.
    if (data === undefined) return;
    if (data === '') throw decryptionFailed('sse_chunk');
    if (data === '[DONE]') {
      if (this.#phase !== 'ended') throw decryptionFailed('encrypted_end');
      this.#phase = 'done';
      return;
    }

    const { field, ciphertext, id } = parseStreamEnvelope(data);
    if (this.#phase === 'ended') throw decryptionFailed('encrypted_end');
    const frame = await this.#decryptFrame(field, ciphertext);
    if (field === 'encrypted_event') return this.#acceptEvent(frame, id);
    this.#acceptTerminal(frame, field, id);
  }

  async #decryptFrame(field: StreamField, ciphertext: unknown) {
    if (typeof ciphertext !== 'string' || !ciphertext)
      throw decryptionFailed(field);
    const params: V4Frame = {
      ciphertext,
      outerStream: true,
      frameKind: streamFrames[field],
      chunkSeq: this.#chunkSeq,
      isFinal: field !== 'encrypted_event',
      field,
      expectedResponseSalt: this.#responseSalt,
    };
    const frame = await this.#open(params);
    this.#responseSalt ??= frame.responseSalt;
    return frame;
  }

  #acceptEvent({ payload, rawText }: DecryptedE2eeV4Payload, outerId: unknown) {
    const { id } = payload;
    if (id != null) {
      if (typeof id !== 'string' || !id) throw decryptionFailed('id');
      if (this.#streamId !== undefined && this.#streamId !== id)
        throw decryptionFailed('id');
      this.#streamId = id;
    }
    if (outerId != null && outerId !== id) throw decryptionFailed('id');
    this.#chunkSeq++;
    return formatSseDataRecord(rawText);
  }

  #acceptTerminal(
    frame: DecryptedE2eeV4Payload,
    field: 'encrypted_end' | 'encrypted_abort',
    outerId: unknown,
  ) {
    requireTerminalCount(frame, field, this.#chunkSeq);
    const error = asJsonObject(frame.payload.error);
    if (field === 'encrypted_abort' && !error) throw decryptionFailed(field);
    if (
      outerId != null &&
      this.#streamId !== undefined &&
      outerId !== this.#streamId
    )
      throw decryptionFailed('id');
    if (error) throw streamAbort(error, frame.rawText);
    this.#phase = 'ended';
  }

  // Delay [DONE] until EOF so trailing data fails before completion is visible.
  finish() {
    if (this.#phase !== 'done') throw decryptionFailed('encrypted_end');
    return 'data: [DONE]\n\n';
  }
}

/** Buffer incomplete UTF-8 and SSE records before decoding each v4 frame. */
export function createE2eeV4SseTransform(
  open: OpenV4Frame,
): TransformStream<Uint8Array, Uint8Array> {
  const stream = new V4StreamDecoder(open);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const encoder = new TextEncoder();
  let pending: Uint8Array | undefined;
  let text = '';
  let streamError: Error | undefined;

  async function emit(
    controller: TransformStreamDefaultController<Uint8Array>,
    record: string,
  ) {
    const rendered = await stream.processRecord(record);
    if (rendered !== undefined) controller.enqueue(encoder.encode(rendered));
  }

  async function consume(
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
        await emit(controller, text);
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
    async flush(controller) {
      try {
        text += decoder.decode();
        if (text) await emit(controller, text);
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
