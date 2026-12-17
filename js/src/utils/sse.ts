export type SseLine = {
  readonly content: string;
  readonly ending: string;
};

type CompleteSseRecord = {
  /** Event lines, including the final line ending. */
  readonly value: string;
  /** The blank line ending that terminates the event. */
  readonly separator: string;
};

type CompleteSseRecords = {
  readonly records: readonly CompleteSseRecord[];
  readonly pending: string;
};

/** Split complete events without treating the CR and LF in CRLF as two lines. */
export function takeCompleteSseRecords(
  value: string,
  eof = false,
): CompleteSseRecords {
  const records: CompleteSseRecord[] = [];
  let recordStart = 0;
  let lineStart = 0;
  let index = 0;
  while (index < value.length) {
    if (value[index] !== '\r' && value[index] !== '\n') {
      index += 1;
      continue;
    }
    // A trailing CR may be the first half of a CRLF split across chunks.
    if (!eof && value[index] === '\r' && index + 1 === value.length) break;
    const lineEnd = index;
    index += value[index] === '\r' && value[index + 1] === '\n' ? 2 : 1;
    if (lineEnd === lineStart) {
      records.push({
        value: value.slice(recordStart, lineStart),
        separator: value.slice(lineStart, index),
      });
      recordStart = index;
    }
    lineStart = index;
  }
  return { records, pending: value.slice(recordStart) };
}

export function splitSseLines(value: string): SseLine[] {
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

export function getSseData(line: string): string | undefined {
  if (line === 'data') return '';
  if (!line.startsWith('data:')) return undefined;
  const value = line.slice('data:'.length);
  return value.startsWith(' ') ? value.slice(1) : value;
}

/** Read the event name; the last event field in a record takes precedence. */
export function getSseEvent(record: string): string | undefined {
  let event: string | undefined;
  for (const { content } of splitSseLines(record)) {
    if (content === 'event') event = '';
    else if (content.startsWith('event:')) {
      const value = content.slice('event:'.length);
      event = value.startsWith(' ') ? value.slice(1) : value;
    }
  }
  return event;
}

/** Join the data fields of one SSE record. */
export function getSseRecordData(record: string): string {
  return splitSseLines(record)
    .map((line) => getSseData(line.content))
    .filter((data) => data !== undefined)
    .join('\n');
}

/** Read event payloads from a complete response body. */
export function getSseDataRecords(text: string): string[] {
  const { records, pending } = takeCompleteSseRecords(text);
  const values = records.map(({ value }) => getSseRecordData(value));
  if (pending) values.push(getSseRecordData(pending));
  return values;
}

export function drainSseRecords(
  body: ReadableStream<Uint8Array>,
  getError: () => Error | undefined,
) {
  // Throwing inside the transform discards queued records. Surface the error
  // on the first read after the last valid record instead.
  const reader = body.getReader();
  return new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        const { value, done } = await reader.read();
        if (!done) controller.enqueue(value);
        else {
          const error = getError();
          if (error) controller.error(error);
          else controller.close();
        }
      },
      cancel: (reason) => reader.cancel(reason),
    },
    { highWaterMark: 0 },
  );
}
