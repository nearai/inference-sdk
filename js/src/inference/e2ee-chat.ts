import * as v from 'valibot';
import {
  SecureChatCompletionResponseSchema,
  SecureChatCompletionStreamChunkSchema,
} from '../schemas';
import type {
  SecureChatCompletionRequest,
  SecureChatCompletionResponse,
  SecureChatCompletionStreamChunk,
  SecureChatJsonObject,
} from '../types/inference-client';
import { concatChunks } from '../utils/common';
import {
  ApiError,
  decryptionFailed,
  invalidInput,
  isApiError,
  isVerificationError,
} from '../utils/errors';
import { drainSseRecords, parseSseFields, sseRecordRanges } from '../utils/sse';
import type { E2eeEncryptionKey } from './e2ee';
import {
  buildE2eeFieldAad,
  decryptE2eeText,
  type E2eeClientKeyPair,
  encryptE2eeText,
} from './e2ee';

export type ParseE2eeChatResponseParams = {
  readonly body: unknown;
};

export type ParseE2eeChatStreamChunkParams = {
  readonly chunk: unknown;
};

export type EncryptE2eeChatRequestParams = {
  readonly body: SecureChatCompletionRequest;
  readonly modelKey: E2eeEncryptionKey;
};

export type EncryptedE2eeChatRequest = {
  readonly body: SecureChatCompletionRequest;
};

export type DecryptE2eeChatResponseParams = {
  readonly body: SecureChatCompletionResponse;
  readonly clientKeyPair: E2eeClientKeyPair;
};

export type DecryptE2eeChatStreamChunkParams = {
  readonly chunk: SecureChatCompletionStreamChunk;
  readonly clientKeyPair: E2eeClientKeyPair;
};

export type CreateE2eeChatSseTransformParams = {
  readonly clientKeyPair: E2eeClientKeyPair;
};

/** Parse an encrypted non-streaming Chat response without leaking a ValiError. */
export function parseE2eeChatResponse({
  body,
}: ParseE2eeChatResponseParams): SecureChatCompletionResponse {
  const parsed = v.safeParse(SecureChatCompletionResponseSchema, body);
  if (!parsed.success) {
    throw invalidResponse({
      path: 'Chat Completions response',
      expected: 'an encrypted Chat Completions response',
      actual: 'invalid',
    });
  }
  return parsed.output;
}

/** Parse one Chat SSE JSON record without leaking a ValiError. */
export function parseE2eeChatStreamChunk({
  chunk,
}: ParseE2eeChatStreamChunkParams): SecureChatCompletionStreamChunk {
  const parsed = v.safeParse(SecureChatCompletionStreamChunkSchema, chunk);
  if (!parsed.success) {
    throw invalidResponse({
      path: 'Chat Completions stream chunk',
      expected: 'a JSON Chat Completions stream chunk',
      actual: 'invalid',
    });
  }
  return parsed.output;
}

/**
 * Encrypt supported Chat request fields using the verified model key.
 */
export function encryptE2eeChatRequest({
  body,
  modelKey,
}: EncryptE2eeChatRequestParams): EncryptedE2eeChatRequest {
  const encrypted: SecureChatJsonObject = { ...body };
  if (Array.isArray(body.messages)) {
    encrypted.messages = body.messages.map((message) =>
      encryptMessage(message, modelKey),
    );
  }
  if (Array.isArray(body.tools)) {
    encrypted.tools = body.tools.map((tool) => encryptTool(tool, modelKey));
  }
  const choice = asJsonObject(body.tool_choice);
  const definition = asJsonObject(choice?.function);
  if (choice && definition) {
    encrypted.tool_choice = {
      ...choice,
      function: encryptFields(
        definition,
        ['name'],
        'tool_choice.function',
        modelKey,
      ),
    };
  }
  const call = asJsonObject(body.function_call);
  if (call) {
    encrypted.function_call = encryptFields(
      call,
      ['name'],
      'function_call',
      modelKey,
    );
  }
  return { body: encrypted as SecureChatCompletionRequest };
}

/** Decrypt a parsed, complete Chat Completions response. */
export function decryptE2eeChatResponse({
  body,
  clientKeyPair,
}: DecryptE2eeChatResponseParams): SecureChatCompletionResponse {
  return decryptChoices(body, 'message', clientKeyPair);
}

/** Decrypt one parsed Chat Completions SSE event. */
export function decryptE2eeChatStreamChunk({
  chunk,
  clientKeyPair,
}: DecryptE2eeChatStreamChunkParams): SecureChatCompletionStreamChunk {
  return decryptChoices(chunk, 'delta', clientKeyPair);
}

/**
 * Create a byte-safe SSE transform for an encrypted Chat Completions stream.
 *
 * It keeps incomplete UTF-8 and incomplete SSE records buffered, preserves
 * comments/control records and `[DONE]`, and only reserializes `data:` records
 * containing Chat Completions chunks.
 */
export function createE2eeChatSseTransform({
  clientKeyPair,
}: CreateE2eeChatSseTransformParams): TransformStream<Uint8Array, Uint8Array> {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const encoder = new TextEncoder();
  let pending: Uint8Array | undefined;
  let text = '';
  let done = false;
  let streamError: Error | undefined;

  function decrypt(record: string, fields = parseSseFields(record)) {
    return encoder.encode(transformSseRecord(record, fields, clientKeyPair));
  }

  const transform = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      if (done) {
        controller.enqueue(chunk);
        return;
      }
      try {
        // Frame raw bytes so a [DONE] event and any following bytes pass through unchanged.
        const bytes = pending ? concatChunks([pending, chunk]) : chunk;
        let decoded = pending?.length ?? 0;
        const { records, pendingStart } = sseRecordRanges(bytes);
        for (const { start, end } of records) {
          text += decoder.decode(bytes.subarray(decoded, end), {
            stream: true,
          });
          const fields = parseSseFields(text);
          if (fields.data === '[DONE]') {
            done = true;
            controller.enqueue(bytes.subarray(start));
            return;
          }
          controller.enqueue(decrypt(text, fields));
          text = '';
          decoded = end;
        }
        // Reject malformed UTF-8 even when a sender never completes the event.
        text += decoder.decode(bytes.subarray(decoded), { stream: true });
        pending =
          pendingStart < bytes.length
            ? bytes.subarray(pendingStart)
            : undefined;
      } catch (cause) {
        streamError = asSseResponseError(cause);
        controller.terminate();
      }
    },
    flush(controller) {
      if (done) return;
      try {
        text += decoder.decode();
        if (text) controller.enqueue(decrypt(text));
      } catch (cause) {
        streamError = asSseResponseError(cause);
      }
    },
  });
  return {
    readable: drainSseRecords(transform.readable, () => streamError),
    writable: transform.writable,
  };
}

function encryptMessage(value: unknown, key: E2eeEncryptionKey) {
  const message = asJsonObject(value);
  if (!message) return value;
  const fields = [
    'content',
    'reasoning_content',
    'reasoning',
    'name',
    'refusal',
  ];
  const encrypted = encryptFields(message, fields, 'messages[]', key);

  const audio = asJsonObject(message.audio);
  if (audio)
    encrypted.audio = encryptFields(audio, ['data'], 'messages[].audio', key);
  if (Array.isArray(message.tool_calls)) {
    encrypted.tool_calls = message.tool_calls.map((tool: unknown) => {
      const record = asJsonObject(tool);
      const call = asJsonObject(record?.function);
      if (!call) return tool;
      return {
        ...record,
        function: encryptFields(
          call,
          ['name', 'arguments'],
          'messages[].tool_calls[].function',
          key,
        ),
      };
    });
  }
  const call = asJsonObject(message.function_call);
  if (call)
    encrypted.function_call = encryptFields(
      call,
      ['name', 'arguments'],
      'messages[].function_call',
      key,
    );
  return encrypted;
}

function encryptTool(value: unknown, key: E2eeEncryptionKey) {
  const tool = asJsonObject(value);
  const definition = asJsonObject(tool?.function);
  if (!definition) return value;
  const encrypted = encryptFields(
    definition,
    ['name', 'description'],
    'tools[].function',
    key,
  );
  if (definition.parameters !== undefined) {
    encrypted.parameters = encryptText(
      JSON.stringify(definition.parameters),
      'tools[].function.parameters',
      key,
    );
  }
  return { ...tool, function: encrypted };
}

function encryptFields(
  record: SecureChatJsonObject,
  fields: string[],
  path: string,
  key: E2eeEncryptionKey,
) {
  const encrypted = { ...record };
  for (const field of fields) {
    const value = record[field];
    if (value == null) continue;
    const label = `${path}.${field}`;
    const plaintext =
      field === 'content' && Array.isArray(value)
        ? JSON.stringify(value)
        : value;
    if (typeof plaintext !== 'string') {
      throw invalidInput({ field: label, reason: 'unsupported_value' });
    }
    encrypted[field] = encryptText(plaintext, label, key);
  }
  return encrypted;
}

function encryptText(
  plaintext: string,
  label: string,
  modelKey: E2eeEncryptionKey,
): string {
  const { associatedData } = modelKey;
  return encryptE2eeText({
    plaintext,
    modelKey:
      associatedData === undefined
        ? modelKey
        : {
            ...modelKey,
            associatedData: buildE2eeFieldAad(associatedData, label),
          },
  });
}

function decryptChoices<
  T extends SecureChatCompletionResponse | SecureChatCompletionStreamChunk,
>(body: T, field: 'message' | 'delta', key: E2eeClientKeyPair): T {
  const choices = responseArray(body.choices, 'choices');
  if (!choices) return { ...body };
  const decrypted = choices.map((choice, index) => {
    const path = `choices[${index}]`;
    const record = requiredResponseObject(choice, path);
    const result = { ...record };
    const message = responseObject(record[field], `${path}.${field}`);
    if (message) {
      const messagePath = `${path}.${field}`;
      result[field] =
        field === 'message'
          ? decryptMessage(message, messagePath, key)
          : decryptDelta(message, messagePath, key);
    }
    const logprobs = responseObject(record.logprobs, `${path}.logprobs`);
    if (logprobs)
      result.logprobs = decryptLogprobs(logprobs, `${path}.logprobs`, key);
    return result;
  });
  return { ...body, choices: decrypted };
}

function decryptMessage(
  message: SecureChatJsonObject,
  path: string,
  key: E2eeClientKeyPair,
) {
  const result = { ...message };
  if (Array.isArray(message.content)) {
    result.content = message.content.map((part: unknown, i) => {
      const itemPath = `${path}.content[${i}]`;
      const record = requiredResponseObject(part, itemPath);
      return decryptFields(record, ['text'], itemPath, key);
    });
  } else {
    decryptField(result, 'content', path, key);
  }
  for (const field of ['reasoning_content', 'reasoning', 'refusal']) {
    decryptField(result, field, path, key);
  }

  const audio = responseObject(message.audio, `${path}.audio`);
  if (audio)
    result.audio = decryptFields(audio, ['data'], `${path}.audio`, key);
  const calls = responseArray(message.tool_calls, `${path}.tool_calls`);
  if (calls) {
    result.tool_calls = calls.map((item, index) => {
      const itemPath = `${path}.tool_calls[${index}]`;
      const record = requiredResponseObject(item, itemPath);
      const call = responseObject(record.function, `${itemPath}.function`);
      if (!call) return item;
      return {
        ...record,
        function: decryptFields(
          call,
          ['name', 'arguments'],
          `${itemPath}.function`,
          key,
        ),
      };
    });
  }
  const call = responseObject(message.function_call, `${path}.function_call`);
  if (call)
    result.function_call = decryptFields(
      call,
      ['name', 'arguments'],
      `${path}.function_call`,
      key,
    );
  return result;
}

function decryptDelta(
  delta: SecureChatJsonObject,
  path: string,
  key: E2eeClientKeyPair,
) {
  const result = decryptMessage(delta, path, key);
  const toolPath = `${path}.nearai_tool_result`;
  const tool = responseObject(delta.nearai_tool_result, toolPath);
  if (tool)
    result.nearai_tool_result = decryptFields(tool, ['output'], toolPath, key);
  return result;
}

function decryptLogprobs(
  logprobs: SecureChatJsonObject,
  path: string,
  key: E2eeClientKeyPair,
) {
  const result = { ...logprobs };
  for (const field of ['content', 'refusal']) {
    const entries = responseArray(logprobs[field], `${path}.${field}`);
    if (entries)
      result[field] = decryptLogprobsEntries(entries, `${path}.${field}`, key);
  }
  return result;
}

function decryptLogprobsEntries(
  entries: readonly unknown[],
  path: string,
  key: E2eeClientKeyPair,
): unknown[] {
  return entries.map((entry, index) => {
    const itemPath = `${path}[${index}]`;
    const record = requiredResponseObject(entry, itemPath);
    const result = decryptFields(record, ['token', 'bytes'], itemPath, key);
    if (typeof result.bytes === 'string') {
      try {
        result.bytes = JSON.parse(result.bytes);
      } catch (cause) {
        throw decryptionFailed(`${itemPath}.bytes`, cause);
      }
    }
    const top = responseArray(record.top_logprobs, `${itemPath}.top_logprobs`);
    if (top)
      result.top_logprobs = decryptLogprobsEntries(
        top,
        `${itemPath}.top_logprobs`,
        key,
      );
    return result;
  });
}

function decryptFields(
  record: SecureChatJsonObject,
  fields: string[],
  path: string,
  key: E2eeClientKeyPair,
) {
  const decrypted = { ...record };
  for (const field of fields) decryptField(decrypted, field, path, key);
  return decrypted;
}

function decryptField(
  record: SecureChatJsonObject,
  field: string,
  path: string,
  clientKeyPair: E2eeClientKeyPair,
) {
  const ciphertext = record[field];
  if (ciphertext == null) return;
  const fieldPath = `${path}.${field}`;
  if (typeof ciphertext !== 'string') {
    throw decryptionFailed(fieldPath);
  }
  record[field] = decryptE2eeText({
    ciphertext,
    clientKeyPair,
    field: fieldPath,
  });
}

function requiredResponseObject(
  value: unknown,
  path: string,
): SecureChatJsonObject {
  const result = asJsonObject(value);
  if (result === undefined) {
    throw decryptionFailed(path);
  }
  return result;
}

function responseObject(
  value: unknown,
  path: string,
): SecureChatJsonObject | undefined {
  return value == null ? undefined : requiredResponseObject(value, path);
}

function responseArray(
  value: unknown,
  path: string,
): readonly unknown[] | undefined {
  if (value == null) return undefined;
  if (!Array.isArray(value)) {
    throw decryptionFailed(path);
  }
  return value;
}

function asJsonObject(value: unknown): SecureChatJsonObject | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  return value as SecureChatJsonObject;
}

function transformSseRecord(
  record: string,
  { event, data, lines, dataLines }: ReturnType<typeof parseSseFields>,
  clientKeyPair: E2eeClientKeyPair,
): string {
  if (!data || data === '[DONE]' || event === 'error') return record;

  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch (cause) {
    throw new ApiError(
      {
        code: 'api.invalid_response',
        details: {
          path: 'Chat Completions SSE data',
          expected: 'a JSON event or [DONE]',
          actual: 'invalid JSON',
        },
      },
      { cause },
    );
  }
  const chunk = parseE2eeChatStreamChunk({ chunk: parsed });
  if (chunk.choices === undefined) return record;
  const decrypted = decryptE2eeChatStreamChunk({
    chunk,
    clientKeyPair,
  });
  // Preserve control fields and the exact line endings around the final data line.
  const output = lines.map(({ content, ending }) => content + ending);
  const last = dataLines.at(-1);
  for (const index of dataLines) {
    output[index] =
      index === last
        ? `data: ${JSON.stringify(decrypted)}${lines[index].ending}`
        : '';
  }
  return output.join('');
}

function asSseResponseError(cause: unknown): ApiError | Error {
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

function invalidResponse(
  details: Extract<
    ApiError['failure'],
    { code: 'api.invalid_response' }
  >['details'],
): ApiError {
  return new ApiError({ code: 'api.invalid_response', details });
}
