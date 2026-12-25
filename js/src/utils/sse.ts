type SseLine = {
  readonly content: string;
  readonly ending: string;
};

// Frame on CR and LF before decoding. Receipts and encrypted streams need exact byte offsets.
export function sseRecordRanges(value: Uint8Array, eof = false) {
  const cr = 13;
  const lf = 10;
  const records = [];
  let start = 0;
  let lineStart = 0;
  let index = 0;
  while (index < value.length) {
    const code = value[index];
    if (code !== cr && code !== lf) {
      index++;
      continue;
    }
    // A trailing CR may be the first half of a CRLF split across chunks.
    if (!eof && code === cr && index + 1 === value.length) break;
    const blank = index === lineStart;
    index += code === cr && value[index + 1] === lf ? 2 : 1;
    if (blank) {
      records.push({ start, end: index });
      start = index;
    }
    lineStart = index;
  }
  return { records, pendingStart: start };
}

function splitSseLines(value: string): SseLine[] {
  const lines: SseLine[] = [];
  let start = 0;
  for (let index = 0; index < value.length; index += 1) {
    if (value[index] !== '\n' && value[index] !== '\r') continue;
    const isCrLf = value[index] === '\r' && value[index + 1] === '\n';
    const ending = isCrLf ? '\r\n' : value[index];
    lines.push({ content: value.slice(start, index), ending });
    start = index + ending.length;
    if (isCrLf) index += 1;
  }
  if (start < value.length) {
    lines.push({ content: value.slice(start), ending: '' });
  }
  return lines;
}

/** Keep the last event field and join data fields, preserving an explicit empty data field. */
export function parseSseFields(record: string) {
  const lines = splitSseLines(record);
  const dataLines: number[] = [];
  const values: string[] = [];
  let event: string | undefined;
  for (const [index, { content }] of lines.entries()) {
    const colon = content.indexOf(':');
    const field = colon < 0 ? content : content.slice(0, colon);
    if (field !== 'event' && field !== 'data') continue;
    let value = colon < 0 ? '' : content.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'event') event = value;
    else {
      dataLines.push(index);
      values.push(value);
    }
  }
  const data = values.length ? values.join('\n') : undefined;
  return { event, data, lines, dataLines };
}

type GetSseError = () => Error | undefined;
type SseEndHandler = {
  signal: AbortSignal;
  finish(): Uint8Array | undefined;
  cancel(reason: unknown): void;
};

export function drainSseRecords(
  body: ReadableStream<Uint8Array>,
  getError: GetSseError,
  onEnd?: SseEndHandler,
) {
  // Throwing inside the transform discards queued records. Surface the error
  // on the first read after the last valid record instead.
  const reader = body.getReader();
  let cancelled = false;
  let detach: (() => void) | undefined;
  function cancel(reason: unknown) {
    cancelled = true;
    detach?.();
    onEnd?.cancel(reason);
    return reader.cancel(reason);
  }
  return new ReadableStream<Uint8Array>(
    {
      start(controller) {
        if (!onEnd) return;
        // Fetch may have closed while the caller still has buffered events to read.
        const { signal } = onEnd;
        const abort = () => {
          controller.error(signal.reason);
          void cancel(signal.reason).catch(() => undefined);
        };
        if (signal.aborted) return abort();
        signal.addEventListener('abort', abort, { once: true });
        detach = () => signal.removeEventListener('abort', abort);
        void reader.closed.catch(detach);
      },
      async pull(controller) {
        const { value, done } = await reader.read();
        if (cancelled) return;
        if (!done) controller.enqueue(value);
        else {
          detach?.();
          const error = getError();
          if (error) controller.error(error);
          else {
            const terminal = onEnd?.finish();
            if (terminal) controller.enqueue(terminal);
            controller.close();
          }
        }
      },
      cancel,
    },
    { highWaterMark: 0 },
  );
}
