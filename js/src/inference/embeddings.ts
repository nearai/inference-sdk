import * as v from 'valibot';
import { captureJson } from '../receipts/capture';
import { ApiError, invalidInput } from '../utils/errors';
import { isJsonContentType } from '../transport/headers';
import type { RequestContext } from './protocol';
import { parseJsonRequest } from './request';

export function parseEmbeddings(context: RequestContext) {
  const { e2ee } = context.config;
  if (e2ee && (e2ee.version !== 4 || e2ee.keyMode !== undefined))
    throw invalidInput({
      field: 'e2ee',
      reason: 'unsupported_value',
      expected: 'E2EE v4 with the default model key for embeddings',
    });
  return parseJsonRequest(context, {
    pinModelKey: true,
    encryptedPath: '/v1/embeddings',
    validate(body) {
      if (body.stream === true)
        throw invalidInput({
          field: 'stream',
          reason: 'unsupported_value',
          expected: 'non-streaming embeddings',
        });
    },
    async receive(reply) {
      const { response } = reply;
      if (!response.ok) return response;
      if (
        !response.body ||
        !isJsonContentType(response.headers.get('content-type'))
      ) {
        void response.body?.cancel().catch(() => undefined);
        throw invalidEmbeddingResponse();
      }
      return captureJson(reply, embeddingReceiptId);
    },
  });
}

const embeddingList = v.object({
  data: v.custom<unknown[]>(
    (items) => Array.isArray(items) && items.length > 0,
  ),
  id: v.optional(v.pipe(v.string(), v.minLength(1))),
});

function embeddingReceiptId(value: unknown) {
  const parsed = v.safeParse(embeddingList, value);
  if (!parsed.success) throw invalidEmbeddingResponse();
  return parsed.output.id;
}

function invalidEmbeddingResponse() {
  return new ApiError({
    code: 'api.invalid_response',
    details: {
      path: 'embeddings',
      expected: 'a non-empty JSON embedding list with an optional non-empty ID',
      actual: 'missing or invalid',
    },
  });
}
