import * as v from 'valibot';
import { CompletionResponseIdSchema } from '../schemas/inference';
import { ApiError } from '../utils/errors';
import { parseSseFields } from '../utils/sse';

export type StreamProtocol = 'chat' | 'responses' | 'messages';

type ReceiptEvent = {
  id?: string;
  terminal?: boolean;
  providerError?: boolean;
};
type EventData = Record<string, unknown>;

export function observeReceiptEvent(
  protocol: StreamProtocol,
  record: string,
  complete: boolean,
  previousId: string | undefined,
): ReceiptEvent {
  if (protocol === 'messages' && !complete) throw invalidCompletionId();
  const { event: name, data = '' } = parseSseFields(record);
  if (name !== 'error') {
    if (!data) return {};
    if (data === '[DONE]' && protocol !== 'messages') return { terminal: true };
  }

  const event: EventData = JSON.parse(data);
  if (!event || typeof event !== 'object' || Array.isArray(event))
    throw invalidCompletionId();
  if (name === 'error' || event.type === 'error')
    return { providerError: true };
  if (protocol === 'messages') return observeMessage(event, name, previousId);
  return observeOpenAiEvent(protocol, event, previousId);
}

function observeMessage(
  event: EventData,
  name: string | undefined,
  previousId: string | undefined,
): ReceiptEvent {
  if (typeof event.type !== 'string' || !event.type)
    throw invalidCompletionId();
  if (name !== undefined && name !== event.type) throw invalidCompletionId();
  if (event.type === 'message_stop') return { terminal: true };
  if (event.type !== 'message_start') return {};
  if (previousId !== undefined) throw invalidCompletionId();
  return { id: parseCompletionId(event.message) };
}

const RESPONSE_TERMINALS = new Set([
  'response.completed',
  'response.incomplete',
  'response.failed',
]);

function observeOpenAiEvent(
  protocol: 'chat' | 'responses',
  event: EventData,
  previousId: string | undefined,
): ReceiptEvent {
  if ('error' in event) return { providerError: true };
  let terminal = false;
  let completion: unknown = event;
  if (protocol === 'responses') {
    terminal =
      typeof event.type === 'string' && RESPONSE_TERMINALS.has(event.type);
    if (!terminal && !('response' in event)) return {};
    completion = event.response;
  } else if (!('id' in event)) {
    return {};
  }
  const id = parseCompletionId(completion);
  if (previousId !== undefined && id !== previousId)
    throw invalidCompletionId();
  return { id, terminal };
}

export function parseCompletionId(value: unknown): string {
  const parsed = v.safeParse(CompletionResponseIdSchema, value);
  if (!parsed.success) {
    throw invalidCompletionId();
  }
  return parsed.output.id;
}

export function invalidCompletionId(cause?: unknown): ApiError {
  return new ApiError(
    {
      code: 'api.invalid_response',
      details: {
        path: 'completion response ID or SSE lifecycle',
        expected: 'a non-empty ID and a complete valid stream',
        actual: 'missing or invalid',
      },
    },
    // A JSON parser error can quote private response content.
    cause === undefined || cause instanceof SyntaxError ? undefined : { cause },
  );
}
