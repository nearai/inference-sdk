import type { Reply } from '../inference/protocol';
import {
  isServerSentEventResponse,
  removeTransformedBodyHeaders,
} from '../transport/headers';
import { concatChunks, parseJsonBytes } from '../utils/common';
import { type ApiError, isApiError } from '../utils/errors';
import { drainSseRecords, sseRecordRanges } from '../utils/sse';
import {
  invalidCompletionId,
  observeReceiptEvent,
  parseCompletionId,
  type StreamProtocol,
} from './events';
import type { SignerPolicy, WireExchange } from './verify';

export type RecordExchange = (
  exchange: WireExchange,
  signerPolicy: SignerPolicy,
) => void;

export type PendingReceipt = {
  requestBody: Uint8Array;
  signerPolicy: SignerPolicy;
  recordExchange: RecordExchange;
};

// A stream can supply its ID before the signed bytes are complete.
export function fillReceipt(
  { requestBody, signerPolicy, recordExchange }: PendingReceipt,
  id: string,
  responseBody: Promise<Uint8Array>,
) {
  recordExchange({ id, requestBody, responseBody }, signerPolicy);
}

export async function captureCompletion(
  protocol: StreamProtocol,
  reply: Reply,
) {
  const { response, signal, receipt, decryptResponse } = reply;
  if (!response.ok) return response;
  if (!response.body) {
    if (decryptResponse) return decryptResponse(response);
    throw invalidCompletionId();
  }
  if (!isServerSentEventResponse(response))
    return captureJson(reply, parseCompletionId);
  if (!decryptResponse)
    return captureStream(response, protocol, signal, receipt);
  // Capture ciphertext while observing IDs and terminal events in plaintext.
  const chunks: Uint8Array[] | undefined = receipt ? [] : undefined;
  const stream = await decryptResponse(captureWire(response, chunks));
  return captureStream(stream, protocol, signal, receipt, chunks);
}

export async function captureJson(
  { response, receipt, decryptResponse }: Reply,
  receiptId: (value: unknown) => string | undefined,
) {
  function capture(bytes: Uint8Array, wire = bytes) {
    let value: unknown;
    try {
      value = parseJsonBytes(bytes);
    } catch (cause) {
      throw invalidCompletionId(cause);
    }
    const id = receiptId(value);
    if (receipt && id !== undefined)
      fillReceipt(receipt, id, Promise.resolve(wire));
  }
  if (decryptResponse) {
    const chunks: Uint8Array[] | undefined = receipt ? [] : undefined;
    const decrypted = await decryptResponse(captureWire(response, chunks));
    capture(
      new Uint8Array(await decrypted.clone().arrayBuffer()),
      chunks && concatChunks(chunks),
    );
    return decrypted;
  }
  // Leave the body and its deadline under the caller's control.
  const chunks: Uint8Array[] = [];
  const body = response.body?.pipeThrough(
    captureChunks(chunks, () => capture(concatChunks(chunks))),
  );
  return new Response(body, response);
}

// Let the decryptor reject an unexpected content type before waiting for EOF.
function captureWire(response: Response, chunks?: Uint8Array[]) {
  if (!chunks || !response.body) return response;
  return new Response(
    response.body.pipeThrough(captureChunks(chunks)),
    response,
  );
}

function captureChunks(chunks: Uint8Array[], flush?: () => void) {
  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      // Buffer.slice() shares memory with the chunk handed to the reader.
      chunks.push(new Uint8Array(chunk));
      controller.enqueue(chunk);
    },
    flush,
  });
}

/** Capture full signed bytes while exposing SSE records only through the terminal event. */
function captureStream(
  response: Response,
  protocol: StreamProtocol,
  signal: AbortSignal,
  receipt?: PendingReceipt,
  wire?: Uint8Array[],
) {
  if (!response.body) return response;
  const capture = new ReceiptTransform(protocol, receipt, wire);
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>(
    capture,
  );
  void response.body.pipeTo(writable).catch(capture.cancel);
  const headers = new Headers(response.headers);
  removeTransformedBodyHeaders(headers);
  const body = drainSseRecords(readable, () => capture.error, {
    signal,
    finish: capture.finish,
    cancel: capture.cancel,
  });
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

type StreamController = TransformStreamDefaultController<Uint8Array>;

class ReceiptTransform implements Transformer<Uint8Array, Uint8Array> {
  private readonly decoder = new TextDecoder('utf-8', { fatal: true });
  private pending?: Uint8Array;
  private terminal?: Uint8Array;
  private id?: string;
  private readonly chunks: Uint8Array[];
  private readonly capturePlaintext: boolean;
  private resolveBody?: (body: Uint8Array) => void;
  private rejectBody?: (reason: unknown) => void;
  error?: ApiError;

  constructor(
    private readonly protocol: StreamProtocol,
    private readonly receipt?: PendingReceipt,
    wire?: Uint8Array[],
  ) {
    this.chunks = wire ?? [];
    this.capturePlaintext = !wire && !!receipt;
  }

  transform(chunk: Uint8Array, controller: StreamController) {
    // The signature also covers bytes after the last visible event.
    if (this.capturePlaintext) this.chunks.push(new Uint8Array(chunk));
    this.frame(chunk, false, controller);
  }

  flush(controller: StreamController) {
    this.frame(new Uint8Array(), true, controller);
    if (this.error) return;
    if (
      this.id === undefined ||
      (this.protocol === 'messages' && !this.terminal)
    )
      this.fail(controller, invalidCompletionId());
  }

  private frame(chunk: Uint8Array, eof: boolean, controller: StreamController) {
    if (this.terminal) return;
    const bytes = this.pending ? concatChunks([this.pending, chunk]) : chunk;
    const { records, pendingStart } = sseRecordRanges(bytes, eof);
    this.pending = undefined;
    for (const { start, end } of records) {
      this.accept(bytes.subarray(start, end), true, controller);
      if (this.terminal || this.error) return;
    }
    if (pendingStart === bytes.length) return;
    const tail = bytes.subarray(pendingStart);
    if (eof) this.accept(tail, false, controller);
    else this.pending = tail;
  }

  private accept(
    record: Uint8Array,
    complete: boolean,
    controller: StreamController,
  ) {
    let event: ReturnType<typeof observeReceiptEvent>;
    try {
      const text = this.decoder.decode(record, { stream: complete });
      event = observeReceiptEvent(this.protocol, text, complete, this.id);
    } catch (cause) {
      return this.fail(
        controller,
        isApiError(cause) ? cause : invalidCompletionId(cause),
      );
    }
    if (event.providerError) {
      // Native SDKs consume the upstream error event, but it cannot produce a receipt.
      controller.enqueue(record);
      return this.fail(controller, invalidCompletionId());
    }
    if (event.id !== undefined && this.id === undefined)
      this.startReceipt(event.id);
    if (!event.terminal) return controller.enqueue(record);
    if (this.id === undefined)
      return this.fail(controller, invalidCompletionId());
    this.terminal = record;
  }

  private startReceipt(id: string) {
    this.id = id;
    if (!this.receipt) return;
    const body = new Promise<Uint8Array>((resolve, reject) => {
      this.resolveBody = resolve;
      this.rejectBody = reject;
    });
    void body.catch(() => undefined);
    fillReceipt(this.receipt, id, body);
  }

  private fail(controller: StreamController, error: ApiError) {
    this.error = error;
    this.cancel(error);
    controller.terminate();
  }

  readonly cancel = (cause: unknown) => {
    this.chunks.length = 0;
    this.rejectBody?.(
      cause ?? new DOMException('Response stream cancelled', 'AbortError'),
    );
  };

  // The source may close while events are still queued. Commit only when
  // the consumer reaches the terminal record or EOF.
  readonly finish = () => {
    this.resolveBody?.(concatChunks(this.chunks));
    this.chunks.length = 0;
    return this.terminal;
  };
}
