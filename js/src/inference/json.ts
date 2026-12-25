import * as v from 'valibot';
import { captureJson, type Reply } from '../response/capture';
import { parseCompletionId } from '../response/events';
import { isJsonContentType } from '../transport/headers';
import { ApiError } from '../utils/errors';
import type { JsonResponsePlan } from './plan';

const embeddingList = v.object({
  data: v.custom<unknown[]>(
    (value) => Array.isArray(value) && value.length > 0,
  ),
  id: v.optional(v.pipe(v.string(), v.minLength(1))),
});

function invalidResult(path: string, expected: string) {
  return new ApiError({
    code: 'api.invalid_response',
    details: { path, expected, actual: 'missing or invalid' },
  });
}

const expectedEmbeddings =
  'a non-empty JSON embedding list with an optional non-empty ID';

export async function receiveJson(
  { payload, receiptId }: JsonResponsePlan,
  reply: Reply,
) {
  const { response } = reply;
  if (!response.ok) return response;
  const id =
    receiptId === 'inference-id'
      ? response.headers.get('inference-id')?.trim()
      : undefined;
  const optionalId = receiptId === 'optional-body';
  if (
    !response.body ||
    !isJsonContentType(response.headers.get('content-type')) ||
    (receiptId === 'inference-id' && !id)
  ) {
    void response.body?.cancel().catch(() => undefined);
    if (optionalId) throw invalidResult('embeddings', expectedEmbeddings);
    throw invalidResult(
      'inference',
      receiptId === 'inference-id' ? 'JSON with Inference-Id' : 'JSON',
    );
  }
  return captureJson(reply, (value) => {
    if (payload === 'embeddings') {
      const parsed = v.safeParse(embeddingList, value);
      if (!parsed.success)
        throw invalidResult('embeddings', expectedEmbeddings);
      if (optionalId) return parsed.output.id;
    } else if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw invalidResult('inference', 'a JSON object');
    }
    return id ?? parseCompletionId(value);
  });
}
